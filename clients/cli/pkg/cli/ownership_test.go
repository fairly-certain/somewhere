package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// ownershipSample is the contract's ownership View sample's rows: an unknown stop with its
// resolutions, unaccounted work and a resource in flight with a sealed checkpoint.
func ownershipSample(t *testing.T) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "contract", "samples", "kernel-view-ownership.json"))
	if err != nil {
		t.Fatal(err)
	}
	var page struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatal(err)
	}
	return page.Rows
}

func TestOwnershipReadsTheLedgerAndNamesEachUnknownsNextAction(t *testing.T) {
	f := newFakeForged(t)
	f.ownership = ownershipSample(t)
	stdout, _, err := f.run(t, "ownership")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"apple/int-9313        unknown",
		"apple/int-9400        unaccounted",
		"firecracker/int-8153  in_flight",
		"apple/int-9313: op_01M6GZ0NM81S1D9JQ8GS4GHR63 (machine.stop.v1) unknown for 30m5s; resolve with observe_again, retry_under_original_attempt, release_with_absence",
		"next: sw ownership resolve apple/int-9313 --resolution observe_again --unknown op_01M6GZ0NM81S1D9JQ8GS4GHR63 --evidence",
		"next: sw fleet adopt apple/int-9400",
		"none yet",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q in\n%s", want, stdout)
		}
	}
	stdout, _, err = f.run(t, "ownership", "-o", "json")
	var page struct {
		View string                  `json:"view"`
		Rows []contract.OwnershipRow `json:"rows"`
	}
	if err != nil || json.Unmarshal([]byte(stdout), &page) != nil || page.View != "ownership" || len(page.Rows) != 3 {
		t.Fatalf("ownership -o json: %v\n%s", err, stdout)
	}
}

func TestFleetMarksTheMachinesTheLedgerListsUnaccounted(t *testing.T) {
	f := newFakeForged(t)
	f.ownership = []map[string]any{{
		"resource": "apple/int-9299", "standing": "unaccounted", "owner": nil, "observed": nil, "confirmed": nil,
		"in_flight": []any{}, "unknowns": []any{}, "checkpoint": map[string]any{"state": "none"}, "next_action": nil,
	}}
	stdout, _, err := f.run(t, "fleet", "--no-color")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(stdout, "\n") {
		if strings.Contains(line, "int-9299") {
			if !strings.Contains(line, "(unaccounted)") {
				t.Fatalf("int-9299 is not marked unaccounted:\n%s", stdout)
			}
			if strings.Contains(line, "this daemon") {
				t.Fatalf("unaccounted int-9299 must not show OWNER 'this daemon':\n%s", stdout)
			}
		}
		if strings.Contains(line, "int-9313") && strings.Contains(line, "(unaccounted)") {
			t.Fatalf("int-9313 is marked unaccounted:\n%s", stdout)
		}
	}

	// sw machine list must also surface (unaccounted) on unaccounted machines.
	listOut, _, err := f.run(t, "machine", "list", "--no-color")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(listOut, "\n") {
		if strings.Contains(line, "int-9299") && !strings.Contains(line, "(unaccounted)") {
			t.Fatalf("sw machine list omitted (unaccounted) for int-9299:\n%s", listOut)
		}
		if strings.Contains(line, "int-9313") && strings.Contains(line, "(unaccounted)") {
			t.Fatalf("sw machine list falsely marked accounted int-9313 as unaccounted:\n%s", listOut)
		}
	}
}

func TestOwnershipResolveSendsTheResolutionToTheRowsOwner(t *testing.T) {
	f := newFakeForged(t)
	f.ownership = ownershipSample(t)
	f.capabilities = append(f.capabilities, kernel.CapabilityResolve)
	if _, _, err := f.run(t, "ownership", "resolve", "apple/int-9313", "--resolution", "observe_again"); err == nil {
		t.Fatal("a resolution without evidence was sent")
	}
	if _, _, err := f.run(t, "ownership", "resolve", "apple/int-9313", "--resolution", "observe_again",
		"--unknown", "op_01M6GZ0NM81S1D9JQ8GS4GHR63", "--evidence", "The runtime answers again."); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	sent := f.sent[len(f.sent)-1]
	if sent.Capability != kernel.CapabilityResolve || sent.Arguments["resolution"] != "observe_again" ||
		sent.Arguments["unknown"] != "op_01M6GZ0NM81S1D9JQ8GS4GHR63" || sent.Arguments["evidence"] != "The runtime answers again." {
		t.Fatalf("sent %+v", sent)
	}
	if to := f.sentTo[len(f.sentTo)-1]; to != "op_01M6GZ0NM81S1D9JQ8GS4GHR60" {
		t.Fatalf("sent to %s, not the owner", to)
	}
}

// unownedUnknownRows is an owned machine and, under the same name, a workflow Lease an unknown
// no owner holds kept (F192): a deploy whose submission's receipt was lost.
func unownedUnknownRows() []map[string]any {
	resolve := func(to, resolution string) map[string]any {
		return map[string]any{
			"kind": "operation", "title": "Release the resource as gone", "capability": kernel.CapabilityResolve,
			"operation": to, "arguments": map[string]any{"resolution": resolution, "unknown": "op_01M6GZ0NM81S1D9JQ8GS4GHR70"},
			"prerequisites": []any{"evidence: what the resolution rests on, in the Intent's evidence member"},
		}
	}
	return []map[string]any{
		{
			"resource": "staging/ns-20", "standing": "unknown", "owner": nil, "observed": nil, "confirmed": nil,
			"in_flight": []any{}, "checkpoint": map[string]any{"state": "none"},
			"unknowns": []any{map[string]any{
				"operation": "op_01M6GZ0NM81S1D9JQ8GS4GHR70", "capability": "deploy.apply.v1", "since": "2026-11-19T10:00:00Z",
				"age_seconds": 600, "reason": "SW_CHILD_FAILED", "message": "its submit child ended failed",
				"resolutions": []any{"release_with_absence"}, "next_action": resolve("op_01M6GZ0NM81S1D9JQ8GS4GHR70", "release_with_absence"),
			}},
			"next_action": resolve("op_01M6GZ0NM81S1D9JQ8GS4GHR70", "release_with_absence"),
		},
		{
			"resource": "staging/ns-20", "standing": "confirmed", "observed": nil, "in_flight": []any{}, "unknowns": []any{},
			"owner":     map[string]any{"operation": "op_01M6GZ0NM81S1D9JQ8GS4GHR60", "key": "owner/resource/staging/ns-20", "since": "2026-11-19T09:00:00Z"},
			"confirmed": nil, "checkpoint": map[string]any{"state": "none"}, "next_action": nil,
		},
	}
}

// A Lease an unknown no owner holds kept is resolved on the unknown Operation itself: the row
// names no owner, and the hint forge ownership prints is the command that does it (F192).
func TestOwnershipResolveReleasesAnUnownedUnknownOnTheOperationItself(t *testing.T) {
	f := newFakeForged(t)
	f.ownership = unownedUnknownRows()
	f.capabilities = append(f.capabilities, kernel.CapabilityResolve)
	stdout, _, err := f.run(t, "ownership")
	if err != nil {
		t.Fatal(err)
	}
	hint := "sw ownership resolve staging/ns-20 --resolution release_with_absence --unknown op_01M6GZ0NM81S1D9JQ8GS4GHR70 --evidence"
	if !strings.Contains(stdout, "next: "+hint) {
		t.Fatalf("missing the hint %q in\n%s", hint, stdout)
	}
	if _, _, err := f.run(t, "ownership", "resolve", "staging/ns-20", "--resolution", "release_with_absence",
		"--unknown", "op_01M6GZ0NM81S1D9JQ8GS4GHR70", "--evidence", "CI shows no build of the submission."); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	sent := f.sent[len(f.sent)-1]
	if sent.Capability != kernel.CapabilityResolve || sent.Arguments["resolution"] != "release_with_absence" ||
		sent.Arguments["unknown"] != "op_01M6GZ0NM81S1D9JQ8GS4GHR70" {
		t.Fatalf("sent %+v", sent)
	}
	if to := f.sentTo[len(f.sentTo)-1]; to != "op_01M6GZ0NM81S1D9JQ8GS4GHR70" {
		t.Fatalf("sent to %s, not the unknown Operation", to)
	}
}
