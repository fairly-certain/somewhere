package gates_test

import (
	"strings"
	"testing"
	"time"
)

// The live gates' timings without a live run (unit M1): a row past the recovery budget fails
// whatever else held, a row within it keeps its verdict, a standing never shown is not a
// sample, and the summary names the budget and writes one scorecard line per measure.
func TestTheRecoveryTimingsHoldRowsToTheBudgetAndSummarise(t *testing.T) {
	within := killRow{Scenario: "stop", Verdict: "pass"}
	timed(&within, recoveryTiming{settled: 2 * time.Second, confirmed: 3 * time.Second, observed: true})
	if within.Verdict != "pass" || within.SettledMs != 2000 || within.ConfirmedMs != 3000 {
		t.Fatalf("a row within the budget: %+v", within)
	}
	past := killRow{Scenario: "stop", Verdict: "pass"}
	timed(&past, recoveryTiming{settled: recoveryBudget + time.Second})
	if !strings.HasPrefix(past.Verdict, "FAIL: settled") || past.ConfirmedMs != -1 {
		t.Fatalf("a row past the budget: %+v", past)
	}
	failed := killRow{Scenario: "start", Verdict: "FAIL: two launches"}
	timed(&failed, recoveryTiming{settled: recoveryBudget + time.Second})
	if !strings.Contains(failed.Verdict, "two launches; settled") {
		t.Fatalf("a failed row keeps its failure: %q", failed.Verdict)
	}
	untimed := killRow{Scenario: "setup", Verdict: "FAIL: unknown"}
	summary, lines := timingSummary([]killRow{within, past, failed, untimed}, "durability.test_kill")
	if !strings.Contains(summary, "| stop | 2 |") || !strings.Contains(summary, "| start | 1 |") || strings.Contains(summary, "setup") {
		t.Fatalf("the summary:\n%s", summary)
	}
	if !strings.Contains(summary, recoveryBudget.String()) {
		t.Fatalf("the summary names no budget:\n%s", summary)
	}
	var metrics []string
	for _, l := range lines {
		metrics = append(metrics, l.Metric+"@"+l.Run)
	}
	want := []string{
		"durability.test_kill.start.restart_to_settled@live",
		"durability.test_kill.stop.restart_to_settled@live",
		"durability.test_kill.stop.restart_to_standing@live",
	}
	if strings.Join(metrics, ",") != strings.Join(want, ",") {
		t.Fatalf("the scorecard lines: %v", metrics)
	}
}
