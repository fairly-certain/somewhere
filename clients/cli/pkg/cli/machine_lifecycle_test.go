package cli

import (
	"bufio"
	"encoding/json"
	"io"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// lastSent is the arguments of the last Intent the fake daemon received, and its
// capability.
func (f *fakeForged) lastSent(t *testing.T) (string, map[string]any) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sent) == 0 {
		t.Fatal("no Intent was sent")
	}
	in := f.sent[len(f.sent)-1]
	return in.Capability, in.Arguments
}

// forge machine create submits machine.create.v1 with every flag given as an argument and
// no other, prints each stage the parent's progress entries name as it begins, and renders
// the composed result.
func TestMachineCreateSubmitsTheIntentAndRendersTheStagesAndResult(t *testing.T) {
	f := newFakeForged(t)
	f.lifecycle = cliLifecycleResult{Machine: "int-1001", Branch: "INT-1001", Source: "base", Action: "created", Provisioned: true}
	stdout, stderr, err := f.run(t, "machine", "create", "int-1001", "--branch", "INT-1001", "--from", "base", "--no-credentials", "--no-agent-credentials", "--refresh-db", "--memory-mib", "4096")
	if err != nil {
		t.Fatal(err)
	}
	capability, arguments := f.lastSent(t)
	want := map[string]any{"machine": "int-1001", "branch": "INT-1001", "from": "base", "no_credentials": true, "no_agent_credentials": true, "refresh_db": true, "memory_mib": float64(4096)}
	if capability != "machine.create.v1" || !maps.Equal(arguments, want) {
		t.Fatalf("sent %s %v, want %v", capability, arguments, want)
	}
	if !strings.HasPrefix(stdout, "created int-1001 for branch INT-1001 from base\n") || !strings.Contains(stdout, "Next:") {
		t.Fatalf("stdout=%q", stdout)
	}
	for _, line := range []string{"Accepted op_", "sw: int-1001 → credentials (1/2)", "sw: int-1001 → companion (2/2)"} {
		if !strings.Contains(stderr, line) {
			t.Errorf("stderr lacks %q:\n%s", line, stderr)
		}
	}
	if strings.Contains(stderr, "done") {
		t.Errorf("the closing progress entry was shown as a stage:\n%s", stderr)
	}
}

// forge machine provision defaults its branch to master and sends only the flags given,
// so the daemon's flow keeps its own defaults, such as reusing the database; refresh sends
// --refresh-db as refresh_db and renders the snapshot details.
func TestMachineProvisionAndRefreshSendOnlyTheFlagsGiven(t *testing.T) {
	f := newFakeForged(t)
	if _, _, err := f.run(t, "machine", "provision", "int-1001"); err != nil {
		t.Fatal(err)
	}
	capability, arguments := f.lastSent(t)
	if capability != "machine.provision.v1" || !maps.Equal(arguments, map[string]any{"machine": "int-1001", "branch": "master"}) {
		t.Fatalf("sent %s %v", capability, arguments)
	}
	if _, _, err := f.run(t, "machine", "provision", "int-1001", "--branch", "INT-1001", "--no-agent-credentials", "--resume"); err != nil {
		t.Fatal(err)
	}
	if _, arguments = f.lastSent(t); !maps.Equal(arguments, map[string]any{"machine": "int-1001", "branch": "INT-1001", "no_agent_credentials": true, "resume": true}) {
		t.Fatalf("sent %v", arguments)
	}
	f.lifecycle = cliLifecycleResult{Machine: "base", Branch: "master", Action: "refreshed", Database: "refreshed",
		Snapshot: "ready-20261011-055129", RemovedSnapshots: []string{"ready-20260911-133145"}, Companion: "synced v0.21.0"}
	stdout, _, err := f.run(t, "machine", "refresh", "base", "--refresh-db")
	if err != nil {
		t.Fatal(err)
	}
	capability, arguments = f.lastSent(t)
	if capability != "machine.refresh.v1" || !maps.Equal(arguments, map[string]any{"machine": "base", "refresh_db": true}) {
		t.Fatalf("sent %s %v", capability, arguments)
	}
	if want := "refreshed base for branch master (snapshot ready-20261011-055129, removed ready-20260911-133145)\ndatabase: refreshed\ncompanion: synced v0.21.0\n"; stdout != want {
		t.Fatalf("got %q want %q", stdout, want)
	}
}

// -o jsonl prints the parent's journal entries, one Entry per line, as they arrive, and
// nothing else; -o json prints the composed result.
func TestLifecycleJSONLPrintsJournalEntries(t *testing.T) {
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "machine", "provision", "int-1001", "--branch", "INT-1001", "-o", "jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	lines := bufio.NewScanner(strings.NewReader(stdout))
	for lines.Scan() {
		var entry contract.Entry
		if err := json.Unmarshal(lines.Bytes(), &entry); err != nil || entry.Operation == "" || entry.Seq == 0 {
			t.Fatalf("a line that is not an Entry: %s (%v)", lines.Text(), err)
		}
		kinds = append(kinds, string(entry.Kind))
	}
	if strings.Join(kinds, ",") != "accepted,intent,admitted,admitted,admitted,result,settled" {
		t.Fatalf("kinds %v", kinds)
	}
	stdout, _, err = f.run(t, "machine", "provision", "int-1001", "--branch", "INT-1001", "-o", "json")
	var result cliLifecycleResult
	if err != nil || json.Unmarshal([]byte(stdout), &result) != nil || result.Action != "provisioned" || result.Branch != "INT-1001" {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
}

// A dry run is an argument of the Intent and its result prints compactly under -o quiet.
func TestLifecycleDryRunsPrintCompactResults(t *testing.T) {
	f := newFakeForged(t)
	for _, args := range [][]string{
		{"machine", "create", "int-1001", "--branch", "INT-1001", "--dry-run", "--output", "quiet"},
		{"machine", "provision", "int-1001", "--branch", "INT-1001", "--dry-run", "--output", "quiet"},
		{"machine", "refresh", "int-1001", "--dry-run", "--output", "quiet"},
	} {
		stdout, _, err := f.run(t, args...)
		if err != nil || !strings.Contains(stdout, `"dry_run":true`) || strings.Contains(stdout, "\n  ") {
			t.Fatalf("args=%v stdout=%q err=%v", args, stdout, err)
		}
		if _, arguments := f.lastSent(t); arguments["dry_run"] != true {
			t.Fatalf("args=%v sent %v", args, arguments)
		}
	}
}

// --no-wait prints the accepted Operation and follows nothing; --key run again follows
// the Operation the key names and submits nothing.
func TestLifecycleNoWaitAndKey(t *testing.T) {
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "machine", "provision", "int-1001", "--key", "cli-provision-1", "--no-wait", "-o", "json")
	var op contract.Operation
	if err != nil || json.Unmarshal([]byte(stdout), &op) != nil || op.Capability != "machine.provision.v1" || op.Intent.Key != "cli-provision-1" {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
	_, stderr, err := f.run(t, "machine", "provision", "int-1001", "--key", "cli-provision-1")
	if err != nil || !strings.Contains(stderr, "Following "+op.ID) || f.sends != 1 {
		t.Fatalf("stderr=%q sends=%d err=%v", stderr, f.sends, err)
	}
	if _, _, err := f.run(t, "machine", "provision", "int-1001", "--key", "bad key"); errorCode(err) != "SW_INTENT_KEY" {
		t.Fatalf("a bad key: %v", err)
	}
}

// A parent that ended failed is the command's error, with the reason the daemon gave
// as its code, the parent Operation ID, and the hint kept.
func TestALifecycleFailureIsTheCommandsError(t *testing.T) {
	f := newFakeForged(t)
	hint := "Full provisioning log inside the VM: ~/.local/state/somewhere/provision/latest.log"
	reason := "SW_CHILD_FAILED"
	f.failure = &contract.ErrorDetail{Code: contract.ErrorCodeFailed, Reason: &reason, Message: "The build stage (op_x) ended faulted.", Hint: &hint}
	_, _, err := f.run(t, "machine", "provision", "int-1001")
	if errorCode(err) != reason || !strings.Contains(err.Error(), "build stage") || !strings.Contains(err.Error(), "op_01JBQ8M7A4C6E8G0J274N6Q8S1") {
		t.Fatalf("err=%v", err)
	}
}

func TestMachineCreateMetadataFlagsAndValidation(t *testing.T) {
	f := newFakeForged(t)
	f.lifecycle = cliLifecycleResult{Machine: "offload-check-1", Action: "created", Provisioned: true}
	_, _, err := f.run(
		t,
		"machine", "create", "offload-check-1",
		"--instance", "boat-dev",
		"--memory-mib", "8192",
		"--metadata", "sw.managed=true",
		"--metadata", "sw.lease_until=2026-11-27T18:00:00Z",
		"--metadata", "sw.reap_action=delete",
		"--metadata", "note=a=b",
	)
	if err != nil {
		t.Fatalf("machine create --metadata failed: %v", err)
	}
	capability, arguments := f.lastSent(t)
	if capability != "machine.create.v1" {
		t.Fatalf("capability=%q, want machine.create.v1", capability)
	}
	if arguments["machine"] != "boat-dev/offload-check-1" || arguments["instance"] != "boat-dev" || arguments["memory_mib"] != float64(8192) {
		t.Fatalf("unexpected create arguments: %v", arguments)
	}
	gotMeta, ok := arguments["metadata"].(map[string]any)
	if !ok {
		t.Fatalf("expected metadata map[string]any, got %T (%v)", arguments["metadata"], arguments["metadata"])
	}
	wantMeta := map[string]any{
		"sw.managed":     "true",
		"sw.lease_until": "2026-11-27T18:00:00Z",
		"sw.reap_action": "delete",
		"note":           "a=b",
	}
	if !maps.Equal(gotMeta, wantMeta) {
		t.Fatalf("metadata=%v, want %v", gotMeta, wantMeta)
	}

	sendsBefore := f.sends
	for _, bad := range []string{"missing-equals", "=empty-key", "   =whitespace-key"} {
		_, _, err := f.run(t, "machine", "create", "offload-bad", "--metadata", bad)
		if errorCode(err) != "SW_MACHINE_METADATA_INVALID" {
			t.Fatalf("bad --metadata %q: got err=%v (code=%q), want SW_MACHINE_METADATA_INVALID", bad, err, errorCode(err))
		}
	}
	if f.sends != sendsBefore {
		t.Fatalf("invalid --metadata must fail before submitting an Intent (sends %d -> %d)", sendsBefore, f.sends)
	}
}

func TestMachineCreateSurfacesApprovalAndFailsFastNonInteractive(t *testing.T) {
	shortenAskPendingGraceForTest(t)
	f := newFakeForged(t)
	f.asking = true
	f.capabilities = append(f.capabilities, kernel.CapabilityAnswer)
	f.lifecycle = cliLifecycleResult{Machine: "int-7536", Branch: "INT-7536", Action: "created", Provisioned: true}
	restore := openTerminal
	t.Cleanup(func() { openTerminal = restore })

	openTerminal = func() (io.ReadCloser, bool) { return io.NopCloser(strings.NewReader("y\n")), true }
	_, _, err := f.run(t, "--non-interactive", "machine", "create", "int-7536", "--branch", "INT-7536", "--key", "create-7536-ni")
	if errorCode(err) != "SW_APPROVAL_REQUIRED" {
		t.Fatalf("machine create --non-interactive with pending ask: got %v (code=%q), want SW_APPROVAL_REQUIRED", err, errorCode(err))
	}

	stdout, stderr, err := f.run(t, "machine", "create", "int-7536", "--branch", "INT-7536", "--key", "create-7536-tty")
	if err != nil {
		t.Fatalf("machine create with tty approval: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	if !strings.Contains(stderr, "Allow it once") || !strings.Contains(stdout, "created int-7536 for branch INT-7536") {
		t.Fatalf("unexpected tty output:\nstdout=%s\nstderr=%s", stdout, stderr)
	}
}

func TestMachineCreateFromSnapshotAndTTLLeases(t *testing.T) {
	fixedNow := time.Date(2026, 12, 27, 18, 0, 0, 0, time.UTC)
	prevNow := machineCreateNow
	machineCreateNow = func() time.Time { return fixedNow }
	t.Cleanup(func() { machineCreateNow = prevNow })

	f := newFakeForged(t)
	f.lifecycle = cliLifecycleResult{Machine: "worker-1", Action: "created", Provisioned: true}

	t.Run("from-snapshot and sliding ttl", func(t *testing.T) {
		if _, _, err := f.run(t, "machine", "create", "worker-1", "--instance", "boat", "--from-snapshot", "snap_toolchain_1", "--ttl", "2h", "--metadata", "owner=bench"); err != nil {
			t.Fatalf("machine create failed: %v", err)
		}
		capName, args := f.lastSent(t)
		if capName != "machine.create.v1" {
			t.Fatalf("capability = %q, want machine.create.v1", capName)
		}
		if args["from"] != "snap_toolchain_1" {
			t.Fatalf("from = %v, want snap_toolchain_1", args["from"])
		}
		if args["ttl_seconds"] != float64(7200) || args["ttl_mode"] != "sliding" || args["reap_action"] != "delete" {
			t.Fatalf("unexpected ttl args: %v", args)
		}
		if _, hasLease := args["lease_until"]; hasLease {
			t.Fatalf("CLI must not compute wall-clock lease_until: %v", args)
		}
		meta, _ := args["metadata"].(map[string]any)
		if meta["owner"] != "bench" {
			t.Fatalf("unexpected metadata: %v", meta)
		}
		for _, reserved := range []string{"sw.managed", "sw.lease_until", "sw.reap_action", "sw.ttl_seconds", "sw.ttl_mode"} {
			if _, ok := meta[reserved]; ok {
				t.Fatalf("CLI must not inject reserved metadata %s: %v", reserved, meta)
			}
		}
	})

	t.Run("ttl-fixed", func(t *testing.T) {
		if _, _, err := f.run(t, "machine", "create", "worker-2", "--ttl", "30m", "--ttl-fixed"); err != nil {
			t.Fatalf("machine create --ttl-fixed failed: %v", err)
		}
		_, args := f.lastSent(t)
		if args["ttl_seconds"] != float64(1800) || args["ttl_mode"] != "fixed" || args["reap_action"] != "delete" {
			t.Fatalf("unexpected fixed ttl args: %v", args)
		}
		if _, hasLease := args["lease_until"]; hasLease {
			t.Fatalf("CLI must not compute wall-clock lease_until: %v", args)
		}
		if _, hasMeta := args["metadata"]; hasMeta {
			t.Fatalf("CLI must not inject metadata for --ttl: %v", args["metadata"])
		}
	})

	t.Run("plan and apply-plan stay deterministic across clock advance", func(t *testing.T) {
		planOut1, _, err := f.run(t, "machine", "create", "worker-drift", "--from-snapshot", "snap_p1", "--ttl", "90m", "--ttl-fixed", "--plan", "-o", "json")
		if err != nil {
			t.Fatalf("machine create --plan failed: %v", err)
		}
		var plan1 mutationPlan
		if err := json.Unmarshal([]byte(planOut1), &plan1); err != nil {
			t.Fatalf("unmarshal plan1: %v (%s)", err, planOut1)
		}
		// Advance clock by 5 minutes between --plan and --apply-plan.
		machineCreateNow = func() time.Time { return fixedNow.Add(5 * time.Minute) }
		t.Cleanup(func() { machineCreateNow = func() time.Time { return fixedNow } })

		planOut2, _, err := f.run(t, "machine", "create", "worker-drift", "--from-snapshot", "snap_p1", "--ttl", "90m", "--ttl-fixed", "--plan", "-o", "json")
		if err != nil {
			t.Fatalf("second machine create --plan failed: %v", err)
		}
		var plan2 mutationPlan
		if err := json.Unmarshal([]byte(planOut2), &plan2); err != nil {
			t.Fatalf("unmarshal plan2: %v (%s)", err, planOut2)
		}
		if plan1.PlanHash != plan2.PlanHash {
			t.Fatalf("plan hash drifted across clock advance: %q != %q", plan1.PlanHash, plan2.PlanHash)
		}
		if _, _, err := f.run(t, "machine", "create", "worker-drift", "--from-snapshot", "snap_p1", "--ttl", "90m", "--ttl-fixed", "--apply-plan", plan1.PlanHash); err != nil {
			t.Fatalf("--apply-plan failed after clock advance: %v", err)
		}
		// Same --key retry 5 minutes later must produce identical payload (no SW_INTENT_KEY_USED).
		machineCreateNow = func() time.Time { return fixedNow.Add(10 * time.Minute) }
		if _, _, err := f.run(t, "machine", "create", "worker-retry", "--from-snapshot", "snap_p1", "--ttl", "90m", "--key", "det-retry-key"); err != nil {
			t.Fatalf("first keyed create failed: %v", err)
		}
		_, firstArgs := f.lastSent(t)
		machineCreateNow = func() time.Time { return fixedNow.Add(15 * time.Minute) }
		if _, _, err := f.run(t, "machine", "create", "worker-retry", "--from-snapshot", "snap_p1", "--ttl", "90m", "--key", "det-retry-key"); err != nil {
			t.Fatalf("second keyed create failed after clock advance: %v", err)
		}
		_, secondArgs := f.lastSent(t)
		firstJSON, _ := json.Marshal(firstArgs)
		secondJSON, _ := json.Marshal(secondArgs)
		if string(firstJSON) != string(secondJSON) {
			t.Fatalf("keyed retry payload drifted: %s != %s", firstJSON, secondJSON)
		}
	})

	t.Run("plan preserves from-snapshot and ttl without reserved metadata duplication", func(t *testing.T) {
		stdout, _, err := f.run(t, "machine", "create", "worker-plan", "--from-snapshot", "snap_p1", "--ttl", "90m", "--ttl-fixed", "--plan", "-o", "json")
		if err != nil {
			t.Fatalf("machine create --plan failed: %v", err)
		}
		if !strings.Contains(stdout, "--from-snapshot") || !strings.Contains(stdout, "--ttl 1h30m0s --ttl-fixed") {
			t.Fatalf("plan output missing expected flags: %s", stdout)
		}
		if strings.Contains(stdout, "sw.ttl_seconds=") || strings.Contains(stdout, "sw.ttl_mode=") {
			t.Fatalf("plan replan command duplicated reserved ttl metadata: %s", stdout)
		}
	})

	t.Run("validation rejects bad combinations and bounds", func(t *testing.T) {
		sendsBefore := f.sends
		cases := []struct {
			code string
			args []string
		}{
			{"SW_USAGE", []string{"--from", "base", "--from-snapshot", "snap_1"}},
			{"SW_USAGE", []string{"--from", "", "--from-snapshot", ""}},
			{"SW_USAGE", []string{"--from-snapshot", "   ", "--plan"}},
			{"SW_USAGE", []string{"--from", "   ", "--plan"}},
			{"SW_MACHINE_TTL_INVALID", []string{"--ttl-fixed"}},
			{"SW_MACHINE_TTL_INVALID", []string{"--ttl", "30s"}},
			{"SW_MACHINE_TTL_INVALID", []string{"--ttl", "0s"}},
			{"SW_MACHINE_TTL_INVALID", []string{"--ttl", "-5m"}},
			{"SW_MACHINE_TTL_INVALID", []string{"--ttl", "721h"}},
			{"SW_MACHINE_TTL_INVALID", []string{"--ttl", "1h", "--metadata", "sw.managed=false"}},
			{"SW_MACHINE_TTL_INVALID", []string{"--ttl", "1h", "--metadata", "sw.lease_until=2026-12-27T20:00:00Z"}},
			{"SW_MACHINE_TTL_INVALID", []string{"--ttl", "1h", "--metadata", "sw.reap_action=stop"}},
			{"SW_MACHINE_TTL_INVALID", []string{"--ttl", "1h", "--metadata", "sw.ttl_seconds=60"}},
			{"SW_MACHINE_TTL_INVALID", []string{"--ttl", "1h", "--metadata", "sw.ttl_mode=fixed"}},
		}
		for _, tc := range cases {
			_, _, err := f.run(t, append([]string{"machine", "create", "bad-vm"}, tc.args...)...)
			if errorCode(err) != tc.code {
				t.Errorf("args %v: got err=%v (code=%q), want %q", tc.args, err, errorCode(err), tc.code)
			}
		}
		if f.sends != sendsBefore {
			t.Fatalf("invalid create flags sent Intents (%d -> %d)", sendsBefore, f.sends)
		}
	})
}
