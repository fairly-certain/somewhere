package gates_test

// The timings the live gates keep for M6's release record (durability delivery, "Release
// evidence and handover", unit M1): restart to observation in every kill row, and the
// checkpoint, pause, export, import, restore and recovery point age of the export gate. Each
// gate writes them into its record and, when SOMEWHERE_SCORECARD names a file, into the
// scorecard as run kind live.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// runLive is the scorecard's run kind for the live gates.
const runLive = "live"

// recoveryBudget is the recovery budget every machine capability declares: the default
// CapabilityDecl::new sets in core/kernel/src/registry.rs, which no capability of the
// machines family overrides. It bounds how long a pending reconciliation may keep asking
// before it ends unknown. The live gates hold each kill row to it: a row whose Operation
// settles later than the budget after the daemon's death fails, though the Docker and
// Firecracker kinds are evidence only. For an evidence-only provider the kernel ends such a
// write unknown at the budget, so a later settle means the budget did not bound recovery.
const recoveryBudget = 10 * time.Minute

// confirmedWithin is how long a row waits for the ownership View to show its machine's
// standing after the Operation settled.
const confirmedWithin = time.Minute

// recoveryTiming is one kill row's restart to observation: from the daemon's death to the
// Operation settled, and to the ownership View showing the machine's standing.
type recoveryTiming struct {
	settled   time.Duration
	confirmed time.Duration
	// observed is false when the View never showed the standing within confirmedWithin.
	observed bool
}

// awaitStanding polls standing until done holds, up to confirmedWithin, and answers how
// long after from it held.
func awaitStanding(from time.Time, standing func() string, done func(string) bool) (time.Duration, bool) {
	if !wait.ForEvery(confirmedWithin, 50*time.Millisecond, func() bool { return done(standing()) }) {
		return 0, false
	}
	return time.Since(from), true
}

// timed fills row's timing, and fails the row when it settled past the recovery budget.
func timed(row *killRow, timing recoveryTiming) {
	row.SettledMs = timing.settled.Milliseconds()
	row.ConfirmedMs = -1
	if timing.observed {
		row.ConfirmedMs = timing.confirmed.Milliseconds()
	}
	if timing.settled > recoveryBudget {
		problem := fmt.Sprintf("settled %s after the death, past the %s recovery budget", timing.settled.Round(time.Millisecond), recoveryBudget)
		if row.Verdict == "pass" {
			row.Verdict = "FAIL: " + problem
		} else {
			row.Verdict += "; " + problem
		}
	}
}

func ms(v int64) string {
	if v < 0 {
		return "not shown"
	}
	return fmt.Sprintf("%d ms", v)
}

// timingSummary is the restart-to-observation table per scenario, with the budget beside
// it, and the scorecard lines under metric, one per scenario and measure.
func timingSummary(rows []killRow, metric string) (string, []scorecard.Line) {
	settled := map[string][]time.Duration{}
	confirmed := map[string][]time.Duration{}
	var scenarios []string
	for _, r := range rows {
		if r.SettledMs == 0 && r.ConfirmedMs == 0 {
			continue
		}
		if _, ok := settled[r.Scenario]; !ok {
			scenarios = append(scenarios, r.Scenario)
		}
		settled[r.Scenario] = append(settled[r.Scenario], time.Duration(r.SettledMs)*time.Millisecond)
		if r.ConfirmedMs >= 0 {
			confirmed[r.Scenario] = append(confirmed[r.Scenario], time.Duration(r.ConfirmedMs)*time.Millisecond)
		}
	}
	if len(scenarios) == 0 {
		return "", nil
	}
	sort.Strings(scenarios)
	q := func(s []time.Duration) string {
		if len(s) == 0 {
			return "none"
		}
		return fmt.Sprintf("%s / %s / %s", scorecard.Quantile(s, 0.5).Round(time.Millisecond),
			scorecard.Quantile(s, 0.95).Round(time.Millisecond), scorecard.Quantile(s, 1).Round(time.Millisecond))
	}
	var b strings.Builder
	b.WriteString("\nRestart to observation, from the daemon's death (or, with an answer lost, the Intent) to the Operation settled and to the ownership View showing the machine's standing:\n\n")
	b.WriteString("| Scenario | Runs | Settled p50 / p95 / max | Standing shown p50 / p95 / max | Recovery budget |\n| --- | --- | --- | --- | --- |\n")
	var lines []scorecard.Line
	for _, s := range scenarios {
		fmt.Fprintf(&b, "| %s | %d | %s | %s | %s |\n", s, len(settled[s]), q(settled[s]), q(confirmed[s]), recoveryBudget)
		if metric == "" {
			continue
		}
		for name, samples := range map[string][]time.Duration{"restart_to_settled": settled[s], "restart_to_standing": confirmed[s]} {
			if len(samples) > 0 {
				lines = append(lines, scorecard.Stamp(scorecard.Line{
					Metric: fmt.Sprintf("%s.%s.%s", metric, s, name), Run: runLive, Stat: "p95", Unit: "ms",
					Value: float64(scorecard.Quantile(samples, 0.95).Microseconds()) / 1000, N: len(samples),
				}))
			}
		}
	}
	sort.Slice(lines, func(i, j int) bool { return lines[i].Metric < lines[j].Metric })
	return b.String(), lines
}

// journalEntries is an Operation's journal entries as they came, up to its settlement.
func (d *killDriver) journalEntries(id string) []string {
	stream := openEvents(d.t, d.h, "/v1/operations/"+id+"/events")
	var out []string
	for {
		e := stream.next(d.t, 5*time.Second)
		out = append(out, e.data)
		var entry struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal([]byte(e.data), &entry) == nil && entry.Kind == "settled" {
			return out
		}
	}
}

// opTiming is an Operation's duration from its journal, accepted to settled, and the time
// its exclusive hold lasted, from its intent entry, where it took its Lease, to its result.
type opTiming struct {
	duration, held   time.Duration
	accepted, result time.Time
}

func (d *killDriver) opTiming(id string) opTiming {
	first, last := journalTimes(d.journalEntries(id))
	out := opTiming{accepted: first["accepted"], result: last["result"]}
	out.duration = last["settled"].Sub(first["accepted"])
	taken := first["intent"]
	if taken.IsZero() {
		taken = first["accepted"]
	}
	out.held = last["result"].Sub(taken)
	return out
}

// checkpointTimings are the export gate's measures for the release record.
type checkpointTimings struct {
	checkpoint, pause, export, imported, restore, startToAnswer, recoveryPointAge time.Duration
	exportBytes                                                                   int64
	// manifest is the independent-destination restore's manifest.json, as the release
	// record shows it.
	manifest string
}

// table is the timings as the record's section, and lines are the scorecard's.
func (c checkpointTimings) table() (string, []scorecard.Line) {
	rows := []struct {
		name, metric, what string
		value              time.Duration
	}{
		{"Checkpoint", "checkpoint", "machine.checkpoint.v1, accepted to settled", c.checkpoint},
		{"Pause", "checkpoint_pause", "the checkpoint's Lease held: its intent entry to its result, while the machine's writes are refused", c.pause},
		{"Export", "export", "machine.checkpoint.export.v1, accepted to settled", c.export},
		{"Import", "import", "machine.checkpoint.import.v1 in the restored daemon, accepted to settled", c.imported},
		{"Restore", "restore", "forged --restore-from started to the restored machine answering, establishment, import and create included", c.restore},
		{"Restore start", "restore_start", "forged --restore-from started to its socket answering", c.startToAnswer},
		{"Recovery point age", "recovery_point_age", "the restored checkpoint's seal to the restore's start", c.recoveryPointAge},
	}
	var b strings.Builder
	b.WriteString("\nTimings for the release record:\n\n| Measure | Value | What it times |\n| --- | --- | --- |\n")
	var lines []scorecard.Line
	for _, r := range rows {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", r.name, r.value.Round(time.Millisecond), r.what)
		lines = append(lines, scorecard.Stamp(scorecard.Line{
			Metric: "durability.docker_export." + r.metric, Run: runLive, Stat: "value", Unit: "ms",
			Value: float64(r.value.Microseconds()) / 1000, N: 1,
		}))
	}
	fmt.Fprintf(&b, "| Export size | %d bytes | the export directory: store snapshot, capture and manifest |\n", c.exportBytes)
	if c.manifest != "" {
		fmt.Fprintf(&b, "\nThe manifest of the export the independent destination restored from:\n\n```json\n%s\n```\n", strings.TrimSpace(c.manifest))
	}
	lines = append(lines, scorecard.Stamp(scorecard.Line{
		Metric: "durability.docker_export.export_bytes", Run: runLive, Stat: "value", Unit: "bytes",
		Value: float64(c.exportBytes), N: 1,
	}))
	return b.String(), lines
}

// journalTimes is when each kind of entry was first and last written in an Operation's
// journal, read from the entries' own instants.
func journalTimes(entries []string) (first, last map[string]time.Time) {
	first, last = map[string]time.Time{}, map[string]time.Time{}
	for _, data := range entries {
		var entry struct {
			Kind string `json:"kind"`
			At   string `json:"at"`
		}
		if json.Unmarshal([]byte(data), &entry) != nil || entry.Kind == "" {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, entry.At)
		if err != nil {
			continue
		}
		if _, ok := first[entry.Kind]; !ok {
			first[entry.Kind] = at
		}
		last[entry.Kind] = at
	}
	return first, last
}
