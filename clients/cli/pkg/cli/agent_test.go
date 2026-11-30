package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// forge agent grant sends the grant as the person and prints the run's principal and the
// delegation block it presents: for, the ceiling, the expiry and the Decision that granted it.
func TestAgentGrantPrintsTheRunsDelegationBlock(t *testing.T) {
	f := newFakeForged(t)
	before := time.Now().UTC().Truncate(time.Second)
	stdout, _, err := f.run(t, "agent", "grant", "--ceiling", "machines-own-ticket", "--expires", "2h", "--run", "agent:claude/run-77c1")
	if err != nil {
		t.Fatal(err)
	}
	var out agentDelegation
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("%v\n%s", err, stdout)
	}
	expires, err := time.Parse(time.RFC3339, out.Delegation.Expires)
	if out.Principal != "agent:claude/run-77c1" || out.Delegation.For != "example@mac" || out.Delegation.Ceiling != "machines-own-ticket" ||
		out.Delegation.GrantedBy != "dec_01JBQA0Z9Y8X7W6V584T3S2R1Q" || err != nil || expires.Sub(before) < 2*time.Hour || expires.Sub(before) > 2*time.Hour+time.Minute {
		t.Fatalf("printed %+v", out)
	}
	sent := f.sent[len(f.sent)-1]
	if sent.Capability != kernel.CapabilityGrant || sent.Arguments["run"] != "agent:claude/run-77c1" || sent.Arguments["ceiling"] != "machines-own-ticket" {
		t.Errorf("sent %+v", sent)
	}
	if _, _, err := f.run(t, "agent", "grant", "--ceiling", "x", "--expires", "0s"); err == nil || !strings.Contains(err.Error(), "positive duration") {
		t.Errorf("a zero expiry: %v", err)
	}
}

// forge operation resume prints the resume View; forge operation export prints the export
// document alone, as the daemon folded it.
func TestOperationResumeAndExportPrintTheDaemonsDocuments(t *testing.T) {
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "operation", "resume", "op_01JBQ9A2B4D6F8H0K2M4P6R8T0")
	if err != nil || !strings.Contains(stdout, `"view": "resume"`) || !strings.Contains(stdout, "cli-9e2a") {
		t.Fatalf("resume: %v\n%s", err, stdout)
	}
	stdout, _, err = f.run(t, "operation", "export", "op_01JBQ9A2B4D6F8H0K2M4P6R8T0", "--format", "atif")
	if err != nil || strings.TrimSpace(stdout) != `{"schema_version":"ATIF-v1.7","session_id":"op_01JBQ9A2B4D6F8H0K2M4P6R8T0"}` {
		t.Fatalf("export: %v\n%s", err, stdout)
	}
	if _, _, err := f.run(t, "operation", "export", "op_x", "--format", "csv"); err == nil {
		t.Fatal("an unknown format was printed")
	}
}
