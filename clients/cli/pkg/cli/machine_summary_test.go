package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func twoCheckoutTwoTicketSummary(rootID string) map[string]any {
	return map[string]any{
		"walk": "machine-summary",
		"root": map[string]any{
			"subject": rootID,
			"kind":    "machine",
			"claims": map[string]any{
				"reproduces": []any{
					map[string]any{
						"object": map[string]any{
							"ref":     "youtrack:BUG-42",
							"title":   "BUG-42 — Crash on boot",
							"state":   "Open",
							"content": "external",
						},
						"writer":    "principal",
						"freshness": "current",
						"note":      "Custom bundle claim type",
					},
				},
			},
			"contains": []any{
				map[string]any{
					"subject": rootID + "/repo/services/api",
					"kind":    "clone",
					"claims":  map[string]any{},
					"contains": []any{
						map[string]any{
							"subject": rootID + "/repo/services/api/checkout/main",
							"kind":    "checkout",
							"claims": map[string]any{
								"checked_out": map[string]any{
									"object":    rootID + "/repo/services/api/branch/INT-9243",
									"writer":    "observer",
									"freshness": "current",
									"column":    "BRANCHES",
								},
								"dirty": map[string]any{
									"value":     2,
									"writer":    "observer",
									"freshness": "current",
								},
							},
						},
						map[string]any{
							"subject": rootID + "/repo/services/api/checkout/wt-9410",
							"kind":    "checkout",
							"claims": map[string]any{
								"checked_out": map[string]any{
									"object":    rootID + "/repo/services/api/branch/INT-9410",
									"writer":    "observer",
									"freshness": "stale",
									"column":    "BRANCHES",
								},
								"dirty": map[string]any{
									"value":     0,
									"writer":    "observer",
									"freshness": "stale",
								},
							},
						},
						map[string]any{
							"subject": rootID + "/repo/services/api/branch/INT-9243",
							"kind":    "branch",
							"claims": map[string]any{
								"implements": []any{
									map[string]any{
										"object": map[string]any{
											"ref":     "youtrack:INT-9243",
											"title":   "INT-9243 — Attendance rollover",
											"state":   "In Progress",
											"content": "external",
										},
										"writer":    "principal",
										"freshness": "current",
										"column":    "TICKETS",
									},
								},
							},
						},
						map[string]any{
							"subject": rootID + "/repo/services/api/branch/INT-9410",
							"kind":    "branch",
							"claims": map[string]any{
								"implements.matched": []any{
									map[string]any{
										"object": map[string]any{
											"ref":     "youtrack:INT-9410",
											"title":   "INT-9410 — Parallel worktrees",
											"content": "external",
										},
										"writer":    "observer",
										"derived":   true,
										"freshness": "stale",
										"column":    "TICKETS",
									},
								},
							},
						},
					},
				},
			},
		},
		"contradictions": []any{},
		"omitted":        map[string]any{"contains": 0, "claims": 0},
		"more":           []string{"claims"},
	}
}

// G3 gate: a fixture with two checkouts and two tickets renders both in `machine list` and
// `machine show`, marks dirty branches with `*`, marks stale values, and renders an unknown
// custom claim type (`reproduces`) in `machine show` with zero CLI changes.
func TestG3MachineListAndShowRenderTwoCheckoutsTwoTicketsAndCustomClaim(t *testing.T) {
	f := startExecFakeDaemon(t)
	now := time.Now().UTC()
	f.machinesCoverage = []contract.CoverageEntry{
		{Source: f.rows[0].ProviderInstance, Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent, ObservedAt: &now},
	}
	f.rows[0].Resource.ID = "res_int9054"
	f.summaryRows = []map[string]any{twoCheckoutTwoTicketSummary("res_int9054")}

	listOut, _, err := f.run("", "machine", "list", "--no-color")
	if err != nil {
		t.Fatalf("machine list: %v", err)
	}
	for _, want := range []string{
		"MACHINE", "STATE", "TICKETS", "BRANCHES", "TITLE", "AGE",
		"int-9054",
		"INT-9243", "INT-9410 (stale)",
		"INT-9243*", "INT-9410 (stale)",
		"INT-9243 — Attendance rollover",
	} {
		if !strings.Contains(listOut, want) {
			t.Fatalf("machine list missing %q:\n%s", want, listOut)
		}
	}

	showOut, _, err := f.run("", "machine", "show", "int-9054", "--no-color")
	if err != nil {
		t.Fatalf("machine show: %v", err)
	}
	for _, want := range []string{
		"machine: int-9054 (running, firecracker)",
		"reproduces: youtrack:BUG-42 BUG-42 — Crash on boot [Open] [external]",
		"INT-9243 — Attendance rollover",
		"INT-9410 — Parallel worktrees",
		"dirty: 2",
		"wt-9410",
	} {
		if !strings.Contains(showOut, want) {
			t.Fatalf("machine show missing %q:\n%s", want, showOut)
		}
	}

	// Dashboard fleet snapshot enriches Title and Ticket from machine-summary too.
	snap, err := (dashboardFleet{
		daemon:    daemonPaths{socket: f.socket, intents: f.intents},
		localName: "lab",
		version:   "v1.0.0",
		now:       time.Now,
	}).Snapshot(context.Background())
	if err != nil {
		t.Fatalf("dashboardFleet.Snapshot: %v", err)
	}
	if len(snap.Hosts) != 1 || len(snap.Hosts[0].Machines) != 1 {
		t.Fatalf("unexpected fleet snapshot: %+v", snap)
	}
	gotMachine := snap.Hosts[0].Machines[0]
	if gotMachine.Title != "INT-9243 — Attendance rollover" || !strings.Contains(gotMachine.Ticket, "INT-9243") || !strings.Contains(gotMachine.Ticket, "INT-9410") {
		t.Fatalf("dashboard machine not enriched from machine-summary: %+v", gotMachine)
	}

	// Title claim uses claims.assert.v1 / claims.retract.v1 on the resource ID.
	if _, _, err := f.run("", "machine", "title", "int-9054", "Custom label"); err != nil {
		t.Fatalf("machine title set: %v", err)
	}
	if len(f.claimCalls) != 1 || f.claimCalls[0].Capability != capability.ClaimsAssertV1 || f.claimCalls[0].Arguments["subject"] != "res_int9054" {
		t.Fatalf("unexpected claim call: %+v", f.claimCalls)
	}
}
