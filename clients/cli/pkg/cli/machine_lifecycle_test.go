package cli

import (
	"bufio"
	"encoding/json"
	"io"
	"maps"
	"strings"
	"testing"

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
