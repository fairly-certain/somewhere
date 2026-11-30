package gates_test

// How a live kill gate runs its scenarios, shared by the kill gate on the Docker kind and the
// kill and track D gates on the Firecracker kind (quality-loop.md, Q2, "The kill gate's resume
// and parallel scenarios"). A gate's scenarios run in subtests, up to its width at once, the
// longest first. A scenario whose rows all pass leaves a pass record keyed by what it tested,
// and a later run that tests the same things carries it over instead of running it again,
// unless the gate's fresh switch is set. The record names each scenario's rows as run now or
// carried over, and from which run.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// liveGate is what the shared run needs to know of one live kill gate: its name in the
// record, its switches and its measure.
type liveGate struct {
	// title names the gate in its record.
	title string
	// recordEnv names the file the record is written to.
	recordEnv string
	// column names the provider's own truth in the rows table.
	column string
	// metric is the scorecard's metric prefix.
	metric string
	// parallelEnv, freshEnv and passesEnv are the gate's width, its switch that ignores every
	// pass record, and the folder of its pass records.
	parallelEnv, freshEnv, passesEnv string
	// weights order the scenarios longest first when more than one runs at once.
	weights map[string]int
}

// killPassKey is what a scenario's rows were judged against: the digests of the harness and
// the gate's own test binary, which holds every scenario's definition and judge, and what
// the provider is. The Docker kind adds its bundle and the engine's version; the Firecracker
// kind adds the installed forge CLI it makes machines with and the installed runtime's
// identity. Mode names a setting that changes which rows a scenario runs. A run carries a
// scenario over only from a pass with the same key, so a rebuilt binary, an edited gate, a
// new CLI or runtime, or a dirty tree that changed any of them cannot reuse a stale pass. The
// commit is not part of it: a commit that changes none of them tests the same thing.
type killPassKey struct {
	Scenario string `json:"scenario"`
	Harness  string `json:"harness_sha256"`
	Bundle   string `json:"bundle_sha256,omitempty"`
	Gate     string `json:"gate_sha256"`
	Engine   string `json:"engine,omitempty"`
	CLI      string `json:"cli_sha256,omitempty"`
	Runtime  string `json:"runtime,omitempty"`
	Mode     string `json:"mode,omitempty"`
}

// keyPart is one named part of a pass key.
type keyPart struct{ name, value string }

func (k killPassKey) parts() []keyPart {
	return []keyPart{
		{"forged-harness", k.Harness}, {"sw-kind-docker bundle", k.Bundle}, {"gate test binary", k.Gate},
		{"Docker engine", k.Engine}, {"forge CLI", k.CLI}, {"Firecracker runtime", k.Runtime}, {"mode", k.Mode},
	}
}

// differs names the first part of the key other has another value of, or is empty.
func (k killPassKey) differs(other killPassKey) string {
	if k.Scenario != other.Scenario {
		return "scenario"
	}
	theirs := other.parts()
	for i, part := range k.parts() {
		if part.value != theirs[i].value {
			return part.name
		}
	}
	return ""
}

// named lists the parts the key holds, for a sentence: "forged-harness, gate test binary and
// Docker engine".
func (k killPassKey) named() string {
	var names []string
	for _, part := range k.parts() {
		if part.value != "" {
			names = append(names, part.name)
		}
	}
	switch len(names) {
	case 0:
		return "nothing"
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// longDigest is a SHA-256 in hex, which the record shortens.
var longDigest = regexp.MustCompile(`\b[0-9a-f]{64}\b`)

// String is the key as the record prints it, each digest cut to its first 12 characters.
func (k killPassKey) String() string {
	var out []string
	for _, part := range k.parts() {
		if part.value != "" {
			out = append(out, part.name+" "+longDigest.ReplaceAllStringFunc(part.value, func(d string) string { return d[:12] }))
		}
	}
	return strings.Join(out, "; ")
}

// killPass is one scenario's pass record: its key, the run that judged it, its rows, and the
// scenario's notes, such as what changed on other machines meanwhile.
type killPass struct {
	Key      killPassKey `json:"key"`
	Run      string      `json:"run"`
	Commit   string      `json:"commit,omitempty"`
	At       time.Time   `json:"at"`
	Parallel int         `json:"parallel"`
	Rows     []killRow   `json:"rows"`
	Notes    string      `json:"notes,omitempty"`
}

func passPath(dir, scenario string) string { return filepath.Join(dir, scenario+".json") }

// resumeFrom answers the pass record in dir the scenario keyed key may be carried over from,
// or nil, and why in a few words either way. fresh is set when the gate's switch freshEnv
// ignores every record.
func resumeFrom(dir string, key killPassKey, freshEnv string, fresh bool) (*killPass, string) {
	if fresh {
		return nil, "runs now: " + freshEnv + "=1 ignores every pass record"
	}
	data, err := os.ReadFile(passPath(dir, key.Scenario)) // #nosec G304 -- a pass record under the gate's own target folder.
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "runs now: no pass record"
	}
	if err != nil {
		return nil, fmt.Sprintf("runs now: its pass record cannot be read: %v", err)
	}
	var pass killPass
	if err := json.Unmarshal(data, &pass); err != nil {
		return nil, fmt.Sprintf("runs now: its pass record does not decode: %v", err)
	}
	if part := pass.Key.differs(key); part != "" {
		return nil, fmt.Sprintf("runs now: its pass record from run %s tested another %s", pass.Run, part)
	}
	if len(pass.Rows) == 0 {
		return nil, fmt.Sprintf("runs now: its pass record from run %s holds no rows", pass.Run)
	}
	for _, row := range pass.Rows {
		if row.Verdict != "pass" {
			return nil, fmt.Sprintf("runs now: its record from run %s holds a failed row", pass.Run)
		}
	}
	return &pass, fmt.Sprintf("carried over from run %s (commit %s): the same %s passed all %d kills; not run now", pass.Run, pass.Commit, key.named(), len(pass.Rows))
}

// writePass writes pass as its scenario's record in dir, whole or not at all.
func writePass(dir string, pass killPass) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(pass, "", "  ")
	if err != nil {
		return err
	}
	path := passPath(dir, pass.Key.Scenario)
	if err := os.WriteFile(path+".new", data, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// forgetPass removes the scenario's pass record from dir: a scenario that runs again stands
// on its new rows alone.
func forgetPass(dir, scenario string) error {
	if err := os.Remove(passPath(dir, scenario)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// widthRule is how many of a gate's scenarios the host carries at once by default: one for
// every four CPUs, no more than the available memory holds at memory each, no more than the
// free disk holds at disk each above headroom, and at most most.
type widthRule struct {
	env      string
	memory   uint64
	disk     uint64
	headroom uint64
	most     int
}

// width is how many scenarios run at once and why: the rule's variable when set, 1 being one
// at a time; otherwise the host's default. available and free are zero when not known.
func (w widthRule) width(env string, cpus int, available, free uint64) (int, string, error) {
	if env != "" {
		n, err := strconv.Atoi(env)
		if err != nil || n < 1 {
			return 0, "", fmt.Errorf("%s=%q: give a whole number of scenarios to run at once, 1 or more", w.env, env)
		}
		return n, fmt.Sprintf("%d at once, as %s sets", n, w.env), nil
	}
	n, why := cpus/4, fmt.Sprintf("one for every four of %d CPUs", cpus)
	if available > 0 && w.memory > 0 {
		if byMemory := int(available / w.memory); byMemory < n {
			n, why = byMemory, fmt.Sprintf("as many as %d MiB of available memory holds at %d MiB each", available>>20, w.memory>>20)
		}
	}
	if free > 0 && w.disk > 0 {
		room := uint64(0)
		if free > w.headroom {
			room = free - w.headroom
		}
		if byDisk := int(room / w.disk); byDisk < n {
			n, why = byDisk, fmt.Sprintf("as many as %d GiB free holds at %d GiB each above %d GiB kept free", free>>30, w.disk>>30, w.headroom>>30)
		}
	}
	if n > w.most {
		n, why = w.most, fmt.Sprintf("the default's ceiling of %d", w.most)
	}
	if n < 1 {
		n = 1
	}
	return n, fmt.Sprintf("%d at once by default: %s; %s=1 runs one at a time", n, why, w.env), nil
}

// memAvailable is the kernel's estimate of the memory available, or zero without /proc.
func memAvailable() uint64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "MemAvailable:"); ok {
			kb, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(rest), " kB"), 10, 64)
			if err == nil {
				return kb << 10
			}
		}
	}
	return 0
}

// killPlanned is one scenario of a run: its name, its key, and the pass it is carried over
// from, if any.
type killPlanned[S any] struct {
	name     string
	scenario S
	key      killPassKey
	resumed  *killPass
	why      string
}

// killPlan is a run of a kill gate: its scenarios in the gate's order, how many run at once,
// and where pass records are kept, empty for none.
type killPlan[S any] struct {
	gate      liveGate
	run       string
	commit    string
	parallel  int
	why       string
	passes    string
	scenarios []killPlanned[S]
	// beside names the other live gates that ran beside this one, or is nil where the gate
	// does not watch for them. Their load keeps the run's timings out of the scorecard.
	beside func() []string
	// partial is why the run stands for less than the whole gate, such as a sample, which
	// keeps its timings out of the scorecard; empty for none.
	partial string
}

// newKillPlan keys each chosen scenario by tested, with its name set, and decides which it
// carries over: from the pass records in passes, unless it is empty or fresh is set.
func newKillPlan[S any](gate liveGate, chosen []S, name func(S) string, tested func(string) killPassKey, passes string, fresh bool) killPlan[S] {
	plan := killPlan[S]{gate: gate, run: time.Now().UTC().Format("20060102T150405Z"), commit: os.Getenv("SOMEWHERE_SCORECARD_COMMIT"), passes: passes}
	for _, s := range chosen {
		p := killPlanned[S]{name: name(s), scenario: s}
		p.key = tested(p.name)
		p.key.Scenario = p.name
		p.why = "runs now: " + gate.passesEnv + " is unset, so no pass record is read or kept"
		if passes != "" {
			p.resumed, p.why = resumeFrom(passes, p.key, gate.freshEnv, fresh)
		}
		plan.scenarios = append(plan.scenarios, p)
	}
	return plan
}

// announce prints the plan before any scenario runs: each scenario, and whether it runs now
// or is carried over.
func (plan killPlan[S]) announce() {
	var lines []string
	for _, p := range plan.scenarios {
		lines = append(lines, fmt.Sprintf("  %s: %s", p.name, p.why))
	}
	_, _ = fmt.Fprintf(os.Stderr, "%s, run %s: %d scenarios, %s\n%s\n", plan.gate.title, plan.run, len(plan.scenarios), plan.why, strings.Join(lines, "\n"))
}

// startOrder is the order the scenarios start in: the gate's own one at a time, and the
// longest first, by the gate's weights, when they run at once. The record keeps the gate's
// order either way.
func (plan killPlan[S]) startOrder() []int {
	order := make([]int, len(plan.scenarios))
	for i := range order {
		order[i] = i
	}
	if plan.parallel > 1 {
		sort.SliceStable(order, func(a, b int) bool {
			return plan.gate.weights[plan.scenarios[order[a]].name] > plan.gate.weights[plan.scenarios[order[b]].name]
		})
	}
	return order
}

// killResult is what a scenario left: its rows, whether it ran to its end, the pass it was
// carried over from instead, and its notes.
type killResult struct {
	rows     []killRow
	started  bool
	complete bool
	resumed  *killPass
	notes    string
	// stopped is the death of the failed row the scenario ended at, and notRun the deaths of
	// the rows after it.
	stopped string
	notRun  []string
}

// each runs every scenario not carried over through run, each in a subtest of its own, so a
// scenario that fails its setup ends alone. plan.parallel workers take the scenarios from one
// queue, the longest first when there is more than one worker, so the longest does not start
// last. A carried-over scenario's result is its pass. each returns once every worker has
// ended.
func (plan killPlan[S]) each(t *testing.T, results []killResult, run func(t *testing.T, p killPlanned[S], result *killResult)) {
	t.Helper()
	queue := make(chan int, len(plan.scenarios))
	for _, i := range plan.startOrder() {
		if p := plan.scenarios[i]; p.resumed != nil {
			results[i] = killResult{resumed: p.resumed, rows: p.resumed.Rows, notes: p.resumed.Notes}
		} else {
			queue <- i
		}
	}
	close(queue)
	t.Run("scenarios", func(t *testing.T) {
		for w := 1; w <= plan.parallel; w++ {
			t.Run(fmt.Sprintf("worker-%d", w), func(t *testing.T) {
				if plan.parallel > 1 {
					t.Parallel()
				}
				for i := range queue {
					p := plan.scenarios[i]
					t.Run(p.name, func(t *testing.T) { run(t, p, &results[i]) })
				}
			})
		}
	})
}

// allPassed says whether a scenario passed: its test did not fail and every row passed.
func allPassed(failed bool, rows []killRow) bool {
	if failed {
		return false
	}
	for _, row := range rows {
		if row.Verdict != "pass" {
			return false
		}
	}
	return true
}

// keepPass writes the scenario's pass record when its test did not fail and every row passed,
// with notes beside the rows. A scenario with no rows, or a run that keeps no records, writes
// none.
func (plan killPlan[S]) keepPass(t *testing.T, p killPlanned[S], rows []killRow, notes string) {
	t.Helper()
	if plan.passes == "" || len(rows) == 0 || !allPassed(t.Failed(), rows) {
		return
	}
	pass := killPass{Key: p.key, Run: plan.run, Commit: plan.commit, At: time.Now().UTC(), Parallel: plan.parallel, Rows: rows, Notes: notes}
	if err := writePass(plan.passes, pass); err != nil {
		t.Errorf("the pass record of %s: %v", p.name, err)
	}
}

// killRecordScenario is one scenario's line of the record's JSON.
type killRecordScenario struct {
	Scenario    string    `json:"scenario"`
	Ran         string    `json:"ran"`
	ResumedFrom string    `json:"resumed_from,omitempty"`
	Key         string    `json:"key,omitempty"`
	Kills       int       `json:"kills"`
	Failed      int       `json:"failed"`
	Rows        []killRow `json:"rows"`
	Notes       string    `json:"notes,omitempty"`
	NotRun      []string  `json:"not_run,omitempty"`
}

// ranText says how a scenario's rows came to be in the record.
func ranText(r killResult, ended string) string {
	switch {
	case r.resumed != nil:
		return fmt.Sprintf("carried over from run %s (commit %s, %s), not run now", r.resumed.Run, r.resumed.Commit, r.resumed.At.Format(time.RFC3339))
	case r.stopped != "":
		return fmt.Sprintf("now, and it ended at its first failed row, %s: %d later kills not run", r.stopped, len(r.notRun))
	case r.complete:
		return "now"
	case r.started:
		return fmt.Sprintf("now, but the gate %s after its last row; its later kills were not run", ended)
	}
	return "not run: the gate " + ended + " before it started"
}

// record writes the run's record: a line for each scenario, in the gate's order whatever
// order they ended in, with its kills, its failures and whether it ran now or was carried
// over; then every row run now, then every row carried over under the run it came from and
// the key it was carried by. The scorecard gets the run's timings only when every scenario run
// now finished, they ran one at a time and no other live gate ran beside them, the way the
// limits were measured.
func (plan killPlan[S]) record(t *testing.T, results []killResult, stop *liveStop) {
	t.Helper()
	ended := unfinished(stop, false)
	var beside []string
	if plan.beside != nil {
		beside = plan.beside()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Run %s at commit %s: %d scenarios, %s.\n\n", plan.run, plan.commit, len(plan.scenarios), plan.why)
	b.WriteString("| Scenario | Kills | Failed | Ran |\n| --- | --- | --- | --- |\n")
	var now []killRow
	var scenarios []killRecordScenario
	var carried strings.Builder
	var notes strings.Builder
	kills, failed, resumed, complete := 0, 0, 0, true
	for i, p := range plan.scenarios {
		r := results[i]
		table, f := rowsTable(r.rows, plan.gate.column)
		line := killRecordScenario{Scenario: p.name, Ran: ranText(r, ended), Kills: len(r.rows), Failed: f, Rows: r.rows, Notes: r.notes, NotRun: r.notRun}
		if r.resumed != nil {
			line.ResumedFrom, line.Key = r.resumed.Run, r.resumed.Key.String()
			resumed += len(r.rows)
			fmt.Fprintf(&carried, "\n%s, carried over from run %s (commit %s, %s), keyed by %s:\n\n%s", p.name, r.resumed.Run, r.resumed.Commit, r.resumed.At.Format(time.RFC3339), line.Key, table)
		} else {
			now = append(now, r.rows...)
			complete = complete && r.complete
		}
		if len(r.notRun) > 0 {
			fmt.Fprintf(&notes, "\n%s ended at its first failed row, %s. Not run: %s.\n", p.name, r.stopped, strings.Join(r.notRun, "; "))
		}
		if r.notes != "" {
			state := "run now"
			if r.resumed != nil {
				state = "carried over from run " + r.resumed.Run
			}
			fmt.Fprintf(&notes, "\n%s (%s): %s\n", p.name, state, r.notes)
		}
		kills, failed = kills+len(r.rows), failed+f
		scenarios = append(scenarios, line)
		fmt.Fprintf(&b, "| %s | %d | %d | %s |\n", line.Scenario, line.Kills, line.Failed, line.Ran)
	}
	fmt.Fprintf(&b, "\n%d kills, %d failed: %d run now, %d carried over from earlier runs and not run now.\n", kills, failed, len(now), resumed)
	if len(beside) > 0 {
		fmt.Fprintf(&b, "\nOther live gates ran beside this one: %s.\n", strings.Join(beside, ", "))
	}
	if len(now) > 0 {
		table, _ := rowsTable(now, plan.gate.column)
		b.WriteString("\nThe kills run now:\n\n" + table)
	}
	if carried.Len() > 0 {
		b.WriteString("\nThe kills carried over from earlier runs, not run now:\n" + carried.String())
	}
	summary, lines := timingSummary(now, plan.gate.metric)
	b.WriteString(summary)
	switch {
	case len(lines) == 0:
	case plan.partial != "":
		b.WriteString("\nThe scorecard gets none of these timings: " + plan.partial + ".\n")
	case !complete:
		b.WriteString("\nThe scorecard gets none of these timings: the run did not finish every scenario, so they cover only part of it.\n")
	case plan.parallel > 1:
		fmt.Fprintf(&b, "\nThe scorecard gets none of these timings: they were measured with up to %d scenarios at once, and the limits hold one at a time. %s=1 measures them.\n", plan.parallel, plan.gate.parallelEnv)
	case len(beside) > 0:
		b.WriteString("\nThe scorecard gets none of these timings: other live gates ran beside this one, and the limits hold for a gate alone.\n")
	default:
		if err := scorecard.Record(lines...); err != nil {
			t.Errorf("the scorecard: %v", err)
		}
	}
	b.WriteString(notes.String())
	t.Logf("%s:\n%s", plan.gate.title, b.String())
	path := os.Getenv(plan.gate.recordEnv)
	if path == "" {
		return
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Errorf("write the record: %v", err)
	}
	data, _ := json.MarshalIndent(map[string]any{"run": plan.run, "commit": plan.commit, "parallel": plan.parallel, "beside": beside, "scenarios": scenarios}, "", "  ")
	if err := os.WriteFile(strings.TrimSuffix(path, filepath.Ext(path))+".json", data, 0o600); err != nil {
		t.Errorf("write the record: %v", err)
	}
}

// executable is the running test binary's path.
func executable(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatalf("the gate's own binary: %v", err)
	}
	return path
}

// digestsOf answers the SHA-256 of each path, read through a symbolic link, into its target.
func digestsOf(t *testing.T, parts map[*string]string) {
	t.Helper()
	for into, path := range parts {
		var err error
		// fileDigest (docker_export_test.go) reads through a symbolic link.
		if *into, _, err = fileDigest(path); err != nil {
			t.Fatalf("the digest of %s: %v", path, err)
		}
	}
}
