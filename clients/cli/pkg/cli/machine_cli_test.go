package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/spf13/cobra"
)

func TestMachineDoctorRetainsHostEvidenceWhenInventoryFails(t *testing.T) {
	t.Parallel()
	for _, format := range []output.Format{output.JSON, output.YAML, output.Table} {
		t.Run(string(format), func(t *testing.T) {
			t.Parallel()
			f := startExecFakeDaemon(t)
			detail := "machine inventory unavailable"
			f.readinessRows = []readinessRow{
				{Step: "firecracker-runtime", Holds: false, Detail: "runtime lacks application publication"},
			}
			f.machinesCoverage = []contract.CoverageEntry{
				{Source: "local", Status: contract.CoverageEntryStatusUnavailable, Detail: &detail, Freshness: contract.CoverageEntryFreshnessCurrent},
			}
			f.hostRows = map[string]dashboard.FleetHost{"local": {Name: "lab", Backend: backendFirecracker}}
			command := newMachineDoctor(&globalOptions{format: format}, daemonPaths{socket: f.socket, intents: f.intents}, "test", role.Host)
			command.SilenceUsage = true
			var stdout bytes.Buffer
			command.SetOut(&stdout)
			command.SetErr(&bytes.Buffer{})
			if err := command.Execute(); err == nil || !strings.Contains(err.Error(), "machine inventory unavailable") {
				t.Fatal("failed inventory lost its failure status", err)
			}
			for _, expected := range []string{"firecracker-runtime", "runtime lacks application publication", "machine inventory unavailable"} {
				if !strings.Contains(stdout.String(), expected) {
					t.Fatalf("discarded %q from doctor evidence: %s", expected, stdout.String())
				}
			}
			if format == output.JSON {
				var result map[string]any
				if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || !strings.Contains(result["inventory_error"].(string), "machine inventory unavailable") {
					t.Fatal("unavailable inventory looked like a successful empty inventory", result, err)
				}
			}
		})
	}
}

// adapterMachine lets a test choose the backend-specific SSH config shapes the CLI renders.
type adapterMachine struct {
	sshResult cliSSHConfigResult
	sshWrite  *bool
}

func (f *adapterMachine) SSHConfig(write bool) (cliSSHConfigResult, error) {
	f.sshWrite = &write
	result := f.sshResult
	if write && result.Needed {
		result.Written = true
	}
	return result, nil
}

func TestMachineInspectRendersAddressForDaemonMachine(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.rows[0].Platform = "linux-amd64"
	f.rows[0].Address = "10.232.1.9"
	f.rows[0].Fleet.Title = "INT-9054 — Example"
	stdout, _, err := f.run("", "machine", "inspect", "int-9054")
	if err != nil {
		t.Fatal(err)
	}
	want := "name: int-9054\nprovider: firecracker\nstate: running\nimage: linux  (amd64)\nuser: dev\naddress: 10.232.1.9\ntitle: INT-9054 — Example\n"
	if stdout != want {
		t.Fatalf("stdout=%q want=%q", stdout, want)
	}
	f.rows[0].Observed = "stopped"
	f.rows[0].Address = ""
	f.rows[0].Fleet.Address = ""
	stdout, _, err = f.run("", "machine", "inspect", "int-9054")
	if err != nil || !strings.Contains(stdout, "address: -\n") {
		t.Fatalf("missing address must render as a dash: %q err=%v", stdout, err)
	}
}

func TestMachineInspectStructuredOutput(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.rows[0].Fleet.SwVersion = "v1.0.0"
	stdout, _, err := f.run("", "machine", "inspect", "int-9054", "--output", "json")
	if err != nil {
		t.Fatal(err)
	}
	var item struct {
		Name      string `json:"name"`
		SwVersion string `json:"sw_version"`
	}
	if json.Unmarshal([]byte(stdout), &item) != nil || item.Name != "int-9054" || item.SwVersion != "v1.0.0" {
		t.Fatalf("stdout=%q", stdout)
	}
	if _, _, err := f.run("", "machine", "inspect"); err == nil {
		t.Fatal("inspect without a name must fail")
	}
}

func TestMachineSSHConfigReportsWhenNotNeeded(t *testing.T) {
	service := &adapterMachine{sshResult: cliSSHConfigResult{Backend: "apple"}}
	stdout, _, err := executeMachine(t, service, "", "machine", "ssh-config")
	if err != nil || stdout != "no SSH configuration is needed for the apple backend\n" {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
	if service.sshWrite == nil || *service.sshWrite {
		t.Fatalf("write flag reached the service unexpectedly: %v", service.sshWrite)
	}
}

func TestMachineSSHConfigPrintsBlockAndAppendsWithWrite(t *testing.T) {
	block := "Host *.firecracker\n  User dev\n  ProxyJump none\n"
	service := &adapterMachine{sshResult: cliSSHConfigResult{Backend: "firecracker", Needed: true, Block: block, Path: "/home/example/.ssh/config"}}
	stdout, _, err := executeMachine(t, service, "", "machine", "ssh-config")
	if err != nil || stdout != block || *service.sshWrite {
		t.Fatalf("stdout=%q write=%v err=%v", stdout, *service.sshWrite, err)
	}
	stdout, _, err = executeMachine(t, service, "", "machine", "ssh-config", "--write")
	if err != nil || !*service.sshWrite || stdout != "appended to /home/example/.ssh/config:\n"+block {
		t.Fatalf("stdout=%q write=%v err=%v", stdout, *service.sshWrite, err)
	}
	stdout, _, err = executeMachine(t, service, "", "machine", "ssh-config", "--write", "--output", "json")
	var result cliSSHConfigResult
	if err != nil || json.Unmarshal([]byte(stdout), &result) != nil || !result.Written || !result.Needed || result.Backend != "firecracker" {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
}

func TestMachineVerifyIsolationRendersTableAndStructured(t *testing.T) {
	f := startExecFakeDaemon(t)
	var m1, m2 viewMachine
	m1.Host, m1.Machine, m1.ProviderInstance, m1.Observed = "lab", "firecracker/int-1", "local", "running"
	m1.Resource.ID, m1.Resource.Generation = "res_fc_1", 1
	m1.Fleet = dashboard.FleetMachine{Name: "int-1", Provider: "firecracker", State: "running"}
	m2.Host, m2.Machine, m2.ProviderInstance, m2.Observed = "lab", "firecracker/int-2", "local", "running"
	m2.Resource.ID, m2.Resource.Generation = "res_fc_2", 1
	m2.Fleet = dashboard.FleetMachine{Name: "int-2", Provider: "firecracker", State: "running"}
	f.rows = []viewMachine{m1, m2}

	written := map[string]string{}
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		m, _ := args["machine"].(string)
		argv, _ := args["argv"].([]any)
		script := ""
		if len(argv) >= 3 {
			script, _ = argv[2].(string)
		}
		switch script {
		case isolationPreflightScript:
			if strings.HasSuffix(m, "/int-1") {
				return 0, "INT-1\nINT-1\n", "", nil
			}
			return 0, "INT-2\nmaster\n", "", nil
		case isolationWriteGuest:
			stdin, _ := args["stdin"].(string)
			written[m] = stdin
			return 0, "", "", nil
		case isolationReadGuest:
			return 0, written[m], "", nil
		case isolationCleanupGuest:
			delete(written, m)
			return 0, "", "", nil
		}
		return 1, "", "unexpected script", nil
	}

	stdout, _, err := f.run("", "machine", "verify-isolation", "int-1", "int-2")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"MACHINE", "PRIMARY BRANCH", "FRONTEND BRANCH", "MACHINE MARKER", "MAC MARKER", "ISOLATED", "int-1", "written-by-int-2", "true"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("isolation table missing %q:\n%s", want, stdout)
		}
	}
	if len(written) != 0 {
		t.Fatalf("cleanup did not remove markers: %+v", written)
	}
	stdout, _, err = f.run("", "machine", "verify-isolation", "int-1", "int-2", "--output", "json")
	var results []cliIsolationResult
	if err != nil || json.Unmarshal([]byte(stdout), &results) != nil || len(results) != 2 || !results[1].Isolated {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
}

func TestMachineVerifyIsolationRequiresTwoMachinesAndKeepsPartialResults(t *testing.T) {
	f := startExecFakeDaemon(t)
	if _, _, err := f.run("", "machine", "verify-isolation", "int-1"); err == nil {
		t.Fatal("one machine must be rejected before the daemon is called")
	}
	var m1, m2 viewMachine
	m1.Host, m1.Machine, m1.ProviderInstance, m1.Observed = "lab", "firecracker/int-1", "local", "running"
	m1.Resource.ID, m1.Resource.Generation = "res_fc_1", 1
	m1.Fleet = dashboard.FleetMachine{Name: "int-1", Provider: "firecracker", State: "running"}
	m2.Host, m2.Machine, m2.ProviderInstance, m2.Observed = "lab", "firecracker/int-2", "local", "running"
	m2.Resource.ID, m2.Resource.Generation = "res_fc_2", 1
	m2.Fleet = dashboard.FleetMachine{Name: "int-2", Provider: "firecracker", State: "running"}
	f.rows = []viewMachine{m1, m2}

	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		m, _ := args["machine"].(string)
		argv, _ := args["argv"].([]any)
		script := ""
		if len(argv) >= 3 {
			script, _ = argv[2].(string)
		}
		switch script {
		case isolationPreflightScript:
			return 0, "INT-1\nmaster\n", "", nil
		case isolationWriteGuest:
			if strings.HasSuffix(m, "/int-2") {
				return 1, "", "read-only fs", nil
			}
			return 0, "", "", nil
		case isolationCleanupGuest:
			return 0, "", "", nil
		}
		return 0, "", "", nil
	}
	stdout, _, err := f.run("", "machine", "verify-isolation", "int-1", "int-2", "--output", "json")
	if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_ISOLATION_WRITE_FAILED") || !strings.Contains(stdout, `"machine": "int-1"`) {
		t.Fatalf("partial results lost: stdout=%q err=%v", stdout, err)
	}
	stdout, _, err = f.run("", "machine", "verify-isolation", "int-1", "int-2")
	if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_ISOLATION_WRITE_FAILED") || !strings.Contains(stdout, "int-1") {
		t.Fatalf("partial table lost: stdout=%q err=%v", stdout, err)
	}
}

func TestMachineDestroyStructuredOutputRequiresYes(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, `{"repositories":[{"path":"services/api","present":true,"changed":0}]}`, "", nil
	}
	stdout, _, err := f.run("int-9054\n", "machine", "destroy", "int-9054", "--output", "json")
	if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_CONFIRMATION_REQUIRED") || f.deleteCalls != 0 {
		t.Fatalf("err=%v calls=%d", err, f.deleteCalls)
	}
	var resp structuredErrorResponse
	if decErr := json.Unmarshal([]byte(stdout), &resp); decErr != nil {
		t.Fatalf("expected structured JSON error on refusal (%v): %q", decErr, stdout)
	}
	if resp.Error.Reason == nil || *resp.Error.Reason != "SW_MACHINE_CONFIRMATION_REQUIRED" {
		t.Fatalf("unexpected error reason: %+v", resp)
	}
	if !strings.Contains(resp.NextCommand, "machine destroy") || !strings.Contains(resp.NextCommand, "--yes") {
		t.Fatalf("expected runnable next_command with --yes, got %q", resp.NextCommand)
	}
}

func TestMachineDestroyUnsafeAnalysisRefusesWithoutForce(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, `{"repositories":[{"path":"services/api","present":true,"changed":1}]}`, "", nil
	}
	stdout, _, err := f.run("int-9054\n", "machine", "destroy", "int-9054")
	if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_UNSAFE") || f.deleteCalls != 0 {
		t.Fatalf("err=%v calls=%d", err, f.deleteCalls)
	}
	if !strings.Contains(stdout, "unsafe [dirty-repository] services/api: 1 uncommitted change(s)") {
		t.Fatalf("stdout=%q", stdout)
	}
}

func TestHostDoctorPrintsWarnings(t *testing.T) {
	f := startExecFakeDaemon(t)
	var stuck viewMachine
	stuck.Host, stuck.Machine, stuck.ProviderInstance, stuck.Observed = "lab", "apple/int-8806", "local", "stopping"
	stuck.Resource.ID, stuck.Resource.Generation = "res_apple_8806", 1
	stuck.Fleet = dashboard.FleetMachine{Name: "int-8806", Provider: "apple", State: "stopping", Stuck: true, StuckFor: "3h0m0s"}
	f.rows = []viewMachine{stuck}
	f.machinesCoverage = []contract.CoverageEntry{{Source: "local", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent}}
	f.hostRows = map[string]dashboard.FleetHost{"local": {Name: "lab", Backend: "apple"}}

	var stdout bytes.Buffer
	command := newMachineDoctor(&globalOptions{format: output.Table}, daemonPaths{socket: f.socket, intents: f.intents}, "v1.0.0", role.Host)
	command.SetOut(&stdout)
	command.SetErr(&bytes.Buffer{})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "stuck: stopping for 3h0m0s") || !strings.Contains(stdout.String(), "warning: 1 machine(s) stuck") {
		t.Fatalf("stdout=%q", stdout.String())
	}
}

func TestHostDoctorReportsStaleProvisioning(t *testing.T) {
	var stdout bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&stdout)
	result := cliVersionDriftResult{HostVersion: "v1.0.0", Backend: "apple", Machines: []cliMachineVersion{
		{Name: "int-9054", State: "running", Version: "v1.0.0", Status: "current", Provisioning: "stale",
			ProvisionDrift: []string{"base image local/somewhere-dev-base:2026-09-24.2 differs from configured local/somewhere-dev-base:2026-10-01.1"}},
		{Name: "int-8806", State: "running", Version: "v1.0.0", Status: "current", Provisioning: "unstamped"},
	}}
	if err := renderMachineDoctor(cmd, &globalOptions{format: output.Table}, result); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PROVISIONING", "stale", "unstamped",
		"int-9054: base image local/somewhere-dev-base:2026-09-24.2 differs from configured local/somewhere-dev-base:2026-10-01.1",
		"re-provision with: sw machine provision int-9054"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("missing %q in %q", want, stdout.String())
		}
	}
	if strings.Contains(stdout.String(), "re-provision with: sw machine provision int-8806") {
		t.Fatalf("an unstamped machine is not known to be stale: %q", stdout.String())
	}
}

func TestMachineTopAndKillCommands(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) >= 4 && argv[3] == "sw-top" {
			return 0, `{"memory_total_mb":12016,"memory_available_mb":6593,"processes":[{"pid":1111,"rss_mb":2100,"command":"java","role":"api"}]}`, "", nil
		}
		if len(argv) >= 4 && argv[3] == "sw-kill" {
			return 0, `{"pid":2222,"signal":"KILL","command":"headless_shell","role":"browser"}`, "", nil
		}
		return 1, "", "unexpected", nil
	}
	stdout, _, err := f.run("", "machine", "top", "9054", "--limit", "1")
	if err != nil {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
	if !strings.Contains(stdout, "int-9054: memory: 5423 MB used of 12016 MB") || !strings.Contains(stdout, "java") || strings.Contains(stdout, "headless_shell") {
		t.Fatalf("stdout=%q", stdout)
	}
	if _, _, err := f.run("", "machine", "top"); err == nil || !strings.Contains(err.Error(), "SW_MACHINE_TOP_TARGET_INVALID") {
		t.Fatalf("missing target accepted: %v", err)
	}
	stdout, _, err = f.run("", "machine", "top", "--all", "--output", "json")
	if err != nil || !strings.HasPrefix(strings.TrimSpace(stdout), "[") {
		t.Fatalf("--all must produce a list: %q err=%v", stdout, err)
	}
	stdout, _, err = f.run("", "machine", "kill", "int-9054", "2222", "--force")
	if err != nil || stdout != "int-9054: sent SIGKILL to 2222 (headless_shell, browser)\n" {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
	if _, _, err := f.run("", "machine", "kill", "int-9054", "0"); err == nil || !strings.Contains(err.Error(), "SW_STACK_KILL_PID_INVALID") {
		t.Fatalf("pid 0 accepted: %v", err)
	}
}

func TestRenderLifecycleLabelsSeedAndListsRepositorySelections(t *testing.T) {
	var out strings.Builder
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	result := cliLifecycleResult{Machine: "int-9102", Branch: "INT-9102", Action: "created-from-image", Seed: "base", Database: "seeded",
		Repositories: []cliRepoSelection{
			{Path: "services/api", Requested: "INT-9102", Selected: "INT-9102", Commit: "dab69cb6a65b2cddca6fa827864fdea93d681199", Source: "online"},
			{Path: "frontends/frontend", Requested: "INT-9102", Selected: "master", Commit: "f50d1530d", Source: "online"},
		}}
	if err := renderLifecycle(cmd, output.Table, result); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, " (seed base)") || strings.Contains(text, "offline") {
		t.Fatalf("online create labelled offline:\n%s", text)
	}
	for _, want := range []string{"REPOSITORY", "services/api        INT-9102   INT-9102  dab69cb6a65b  online", "frontends/frontend  INT-9102   master    f50d1530d     online"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q:\n%s", want, text)
		}
	}
	out.Reset()
	result.Offline, result.Repositories = true, nil
	if err := renderLifecycle(cmd, output.Table, result); err != nil || !strings.Contains(out.String(), " (offline seed base)") {
		t.Fatalf("offline create=%q err=%v", out.String(), err)
	}
	// A daemon's result that carried only the branches lists each repository without its
	// commit, and counts a group whose paths it left out.
	out.Reset()
	result.Offline, result.Branches = false, []cliBranchSelection{
		{Requested: "INT-9102", Selected: "INT-9102", Source: "online", Count: 1, Repositories: []string{"services/api"}},
		{Requested: "INT-9102", Selected: "master", Source: "online", Count: 50},
	}
	if err := renderLifecycle(cmd, output.Table, result); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"services/api       INT-9102   INT-9102  -       online", "(50 repositories)  INT-9102   master    -       online"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q:\n%s", want, out.String())
		}
	}
}

// TestRenderLifecycleExactLines pins the whole text output for each optional
// part of a lifecycle result, alone and all together.
func TestRenderLifecycleExactLines(t *testing.T) {
	base := cliLifecycleResult{Machine: "base", Branch: "master", Action: "refreshed"}
	cases := []struct {
		name   string
		change func(*cliLifecycleResult)
		want   string
	}{
		{"minimal", func(*cliLifecycleResult) {}, "refreshed base for branch master\n"},
		{"source", func(r *cliLifecycleResult) { r.Source = "base" }, "refreshed base for branch master from base\n"},
		{"online seed", func(r *cliLifecycleResult) { r.Seed = "base" }, "refreshed base for branch master (seed base)\n"},
		{"offline seed", func(r *cliLifecycleResult) { r.Seed, r.Offline = "base", true }, "refreshed base for branch master (offline seed base)\n"},
		{"offline without seed", func(r *cliLifecycleResult) { r.Offline = true }, "refreshed base for branch master\n"},
		{"memory", func(r *cliLifecycleResult) { r.MemoryMiB = 12288 }, "refreshed base for branch master (capped at 12288 MiB)\n"},
		{"snapshot", func(r *cliLifecycleResult) { r.Snapshot = "ready-2" }, "refreshed base for branch master (snapshot ready-2)\n"},
		{"snapshot rotation", func(r *cliLifecycleResult) {
			r.Snapshot, r.RemovedSnapshots = "ready-3", []string{"ready-1", "ready-2"}
		}, "refreshed base for branch master (snapshot ready-3, removed ready-1 ready-2)\n"},
		{"removed without snapshot", func(r *cliLifecycleResult) { r.RemovedSnapshots = []string{"ready-1"} }, "refreshed base for branch master\n"},
		{"database", func(r *cliLifecycleResult) { r.Database = "inherited" }, "refreshed base for branch master\ndatabase: inherited\n"},
		{"companion", func(r *cliLifecycleResult) { r.Companion = "synced v1.2.3" }, "refreshed base for branch master\ncompanion: synced v1.2.3\n"},
		{"everything", func(r *cliLifecycleResult) {
			r.Source, r.Seed, r.Offline, r.MemoryMiB = "base", "base", true, 8192
			r.Snapshot, r.RemovedSnapshots = "ready-3", []string{"ready-1"}
			r.Database, r.Companion = "seeded", "synced v1.2.3"
			r.Repositories = []cliRepoSelection{
				{Path: "services/api", Requested: "INT-1", Selected: "INT-1", Commit: "dab69cb6a65b2cddca6fa827864fdea93d681199", Source: "online", RefSource: "local", FallbackReason: "remote-absent"},
				{Path: "frontends/frontend", Requested: "INT-1", Selected: "master", Commit: "f50d1530d", Source: "offline"},
			}
		}, "refreshed base for branch master from base (offline seed base) (capped at 8192 MiB) (snapshot ready-3, removed ready-1)\n" +
			"database: seeded\ncompanion: synced v1.2.3\n" +
			"REPOSITORY          REQUESTED  SELECTED  COMMIT        SOURCE   REF    REASON\n" +
			"services/api        INT-1      INT-1     dab69cb6a65b  online   local  remote-absent\n" +
			"frontends/frontend  INT-1      master    f50d1530d     offline  -      -\n"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			result := base
			test.change(&result)
			var out strings.Builder
			cmd := &cobra.Command{}
			cmd.SetOut(&out)
			if err := renderLifecycle(cmd, output.Table, result); err != nil {
				t.Fatal(err)
			}
			if out.String() != test.want {
				t.Fatalf("got:\n%q\nwant:\n%q", out.String(), test.want)
			}
		})
	}
}

func TestRemoteMachineInspectAndDetailUseProviderDefaults(t *testing.T) {
	f := startExecFakeDaemon(t)
	var dt, e2b, mod viewMachine
	dt.Host, dt.Machine, dt.ProviderInstance, dt.Observed = "lab", "daytona/dt-box", "daytona", "running"
	dt.Resource.ID, dt.Resource.Generation = "res_dt_1", 1
	dt.Fleet = dashboard.FleetMachine{Name: "dt-box", Provider: "daytona", State: "running", Address: "https://30000-dt.daytonaproxy01.eu"}
	e2b.Host, e2b.Machine, e2b.ProviderInstance, e2b.Observed = "lab", "e2b/e2b-box", "e2b", "running"
	e2b.Resource.ID, e2b.Resource.Generation = "res_e2b_1", 1
	e2b.Fleet = dashboard.FleetMachine{Name: "e2b-box", Provider: "e2b", State: "running"}
	mod.Host, mod.Machine, mod.ProviderInstance, mod.Observed = "lab", "modal/mod-box", "modal", "running"
	mod.Resource.ID, mod.Resource.Generation = "res_mod_1", 1
	mod.Fleet = dashboard.FleetMachine{Name: "mod-box", Provider: "modal", State: "running"}
	f.rows = []viewMachine{dt, e2b, mod}

	stdout, _, err := f.run("", "machine", "inspect", "daytona/dt-box", "-o", "json")
	if err != nil {
		t.Fatalf("inspect daytona failed: %v", err)
	}
	if !strings.Contains(stdout, `"username": "daytona"`) {
		t.Fatalf("expected username=daytona in inspect output: %s", stdout)
	}
	if strings.Contains(stdout, "dev@") || strings.Contains(stdout, "forge.test") {
		t.Fatalf("remote inspect leaked local firecracker defaults: %s", stdout)
	}

	detailOut, _, err := f.run("", "machine", "detail", "daytona/dt-box", "-o", "json")
	if err != nil {
		t.Fatalf("detail daytona failed: %v", err)
	}
	if !strings.Contains(detailOut, `"local": false`) || !strings.Contains(detailOut, `"username": "daytona"`) {
		t.Fatalf("expected local=false and username=daytona in detail output: %s", detailOut)
	}
	if strings.Contains(detailOut, "dev@") || strings.Contains(detailOut, ".forge.test") {
		t.Fatalf("remote detail leaked fake SSH target: %s", detailOut)
	}

	e2bOut, _, err := f.run("", "machine", "inspect", "e2b/e2b-box", "-o", "json")
	if err != nil || !strings.Contains(e2bOut, `"username": "user"`) {
		t.Fatalf("inspect e2b failed: err=%v out=%s", err, e2bOut)
	}
	modOut, _, err := f.run("", "machine", "inspect", "modal/mod-box", "-o", "json")
	if err != nil || !strings.Contains(modOut, `"username": "root"`) {
		t.Fatalf("inspect modal failed: err=%v out=%s", err, modOut)
	}
}

func TestDoctorSurfacesAllReadinessSubjectsAndFixes(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	f := startExecFakeDaemon(t)
	fixArgs := []string{"forge vpn connect"}
	detail := "faulted after 5 resumes"
	f.readinessRows = []readinessRow{
		{Step: "heartbeat", Holds: true, Detail: "daemon healthy"},
		{Step: "gateway", Holds: false, Detail: "gateway unreachable", Fix: &contract.ErrorAction{Kind: contract.ErrorActionKindCopy, Title: "Reconnect VPN", Args: &fixArgs}},
	}
	f.readinessCov = []contract.CoverageEntry{
		{Source: "local", Status: contract.CoverageEntryStatusUnavailable, Detail: &detail},
	}
	out, _, err := f.run("", "doctor")
	if err != nil {
		t.Fatalf("doctor failed: %v", err)
	}
	for _, want := range []string{"1 host check(s) passed", "fail", "gateway unreachable", "fix: forge vpn connect", "warn", "faulted after 5 resumes"} {
		if !strings.Contains(out, want) {
			t.Fatalf("doctor output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "daemon healthy") {
		t.Fatalf("doctor default output should summarize ok checks rather than listing them:\n%s", out)
	}

	verboseOut, _, err := f.run("", "doctor", "--verbose")
	if err != nil {
		t.Fatalf("doctor --verbose failed: %v", err)
	}
	for _, want := range []string{"daemon healthy", "fail", "gateway unreachable", "fix: forge vpn connect", "warn", "faulted after 5 resumes"} {
		if !strings.Contains(verboseOut, want) {
			t.Fatalf("doctor --verbose output missing %q:\n%s", want, verboseOut)
		}
	}
}
