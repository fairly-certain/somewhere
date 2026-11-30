package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

// forge machine facts asks forged for a facts read and prints the facts View, every page
// of it. It sends no start: a stopped machine stays stopped. --wake submits
// machine.start.v1 first, for the target the machines View names, as its own action.
func TestMachineFactsReadsThroughTheDaemonAndWakesOnlyWhenAsked(t *testing.T) {
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "machine", "facts", "apple/int-9313", "--repo", "mis", "--groups", "checkout", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var result factsResult
	if err := json.Unmarshal([]byte(stdout), &result); err != nil || result.Schema != MachineFactsSchema || len(result.Actions) != 1 ||
		result.Actions[0].Capability != "facts.observe.v1" {
		t.Fatalf("result %s: %v", stdout, err)
	}
	var view struct {
		Rows      []map[string]any `json:"rows"`
		Omissions map[string]any   `json:"omissions"`
	}
	if err := json.Unmarshal(result.View, &view); err != nil || len(view.Rows) != 2 || view.Omissions["continuation"] != nil {
		t.Fatalf("every page of the View: %s", result.View)
	}
	if len(f.sent) != 1 || f.sent[0].Capability != "facts.observe.v1" || f.sent[0].Arguments["repo"] != "mis" {
		t.Fatalf("sent %+v", f.sent)
	}

	stdout, _, err = f.run(t, "machine", "facts", "int-9313", "--wake")
	if err != nil {
		t.Fatal(err)
	}
	if len(f.sent) != 3 || f.sent[1].Capability != "machine.start.v1" || f.sent[1].Arguments["machine"] != "apple/int-9313" ||
		f.sent[2].Capability != "facts.observe.v1" {
		t.Fatalf("a wake is an explicit start first: %+v", f.sent)
	}
	if !strings.Contains(stdout, "machine.start.v1") || !strings.Contains(stdout, "checkout.branch") || !strings.Contains(stdout, "INT-9313") {
		t.Fatalf("table %s", stdout)
	}
}

// forge machine diagnose submits the profile's diagnosis, prints the View with the finding
// marked inferred and the recovery as a next action it does not run, and exits nonzero for
// a fault.
func TestMachineDiagnoseReadsTheDiagnosisAndRunsNoRecovery(t *testing.T) {
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "machine", "diagnose", "apple/int-9313", "--profile", "network")
	if errorCode(err) != "SW_DIAGNOSIS_FAULT" {
		t.Fatalf("a fault exits nonzero: %v", err)
	}
	if !strings.Contains(stdout, "inferred") || !strings.Contains(stdout, "next: Copy the AWS session (aws.sync.v1, idempotent_write)") {
		t.Fatalf("table %s", stdout)
	}
	if len(f.sent) != 1 || f.sent[0].Capability != "diagnosis.network.v1" {
		t.Fatalf("a diagnosis sent %+v", f.sent)
	}
	if _, _, err := f.run(t, "machine", "diagnose", "apple/int-9313", "--profile", "weather"); errorCode(err) != "SW_DIAGNOSIS_PROFILE" {
		t.Fatalf("an unknown profile: %v", err)
	}
}
