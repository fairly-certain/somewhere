package gates_test

// The Docker kill gate's order, stop rule, invariant reader and sample (development-loop-plan.md,
// phase 7, "The kill gate (item 4)"). The scenarios run cheapest first. A scenario ends at its
// first failed row. A row fails naming the invariant when its daemon printed a breach. Outside a
// cut, fork and pool-fill run one boundary in eight, the remainder rotating so that eight passes
// cover every boundary; SOMEWHERE_DOCKER_KILL_FRESH=1 opens a cut, and every run until each scenario
// has passed whole in it runs every boundary. SOMEWHERE_DOCKER_KILL_PLAN=1 prints the plan only.

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// sampleEvery is the share of boundaries a sampled pass runs: one in sampleEvery.
const sampleEvery = 8

// sampledScenarios are sampled outside a cut: 347 of the gate's 723 kills, 65% of its time.
var sampledScenarios = []string{"fork", "pool-fill"}

// killSample is which boundaries a pass runs: every one when every is zero, else boundary n,
// from 1, when n-1 leaves remainder on division by every.
type killSample struct{ every, remainder int }

func (k killSample) boundaries(total int) []int {
	var out []int
	for n := 1; n <= total; n++ {
		if k.every == 0 || (n-1)%k.every == k.remainder {
			out = append(out, n)
		}
	}
	return out
}

// mode is the sample as a pass key's mode, empty for every boundary, so a sampled pass is
// never carried over as a whole one or as another sample.
func (k killSample) mode() string {
	if k.every == 0 {
		return ""
	}
	return fmt.Sprintf("sampled, remainder %d of %d", k.remainder, k.every)
}

// kills is how many rows the scenario makes with boundaries boundary kills: one for each,
// one after each answer it lists, and three for each engine point.
func (s killScenario) kills(boundaries int) int {
	return boundaries + len(s.answered) + 3*len(s.engine)
}

// whole is the scenario's kills when it runs every boundary.
func (s killScenario) whole() int { return s.kills(s.boundaries) }

// thisPass is the scenario's kills with its sample.
func (s killScenario) thisPass() int { return s.kills(len(s.sample.boundaries(s.boundaries))) }

// killOrder is the scenarios in ascending order of kills, ties by name.
func killOrder(scenarios []killScenario) []killScenario {
	out := slices.Clone(scenarios)
	slices.SortStableFunc(out, func(a, b killScenario) int {
		return cmp.Or(cmp.Compare(a.whole(), b.whole()), cmp.Compare(a.name, b.name))
	})
	return out
}

// readPass is the record named name among the pass records, or nil when there is none. The
// cut's marker is the record named cut, whose run opened the cut.
func readPass(passes, name string) (*killPass, error) {
	data, err := os.ReadFile(passPath(passes, name)) // #nosec G304 -- a record under the gate's own target folder.
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var pass killPass
	if err == nil {
		err = json.Unmarshal(data, &pass)
	}
	if err != nil {
		return nil, fmt.Errorf("the record %s: %w", name, err)
	}
	return &pass, nil
}

// nextRemainder follows the scenario's last pass: a sampled pass's remainder plus one, else 0.
// The record is the counter, so a failed or missing pass starts the rotation again.
func nextRemainder(passes, scenario string) int {
	var r, every int
	if pass, _ := readPass(passes, scenario); pass != nil {
		if _, err := fmt.Sscanf(pass.Key.Mode, "sampled, remainder %d of %d", &r, &every); err == nil && every == sampleEvery {
			return (r + 1) % sampleEvery
		}
	}
	return 0
}

// dockerKillPlan is the run's plan: the scenarios SOMEWHERE_DOCKER_KILL_ONLY names in the gate's
// order, keyed by tested, carried over where a pass allows, fork and pool-fill sampled outside
// a cut. It reads the pass records and writes nothing.
func dockerKillPlan(only, passes string, fresh bool, tested killPassKey) (dockerPlan, error) {
	chosen, err := chooseScenarios(only)
	var cut *killPass
	if err == nil && passes != "" {
		cut, err = readPass(passes, "cut")
	}
	if err != nil {
		return dockerPlan{}, err
	}
	every := "SOMEWHERE_DOCKER_KILL_FRESH=1, a cut, runs every boundary"
	switch {
	case passes == "":
		every = "SOMEWHERE_DOCKER_KILL_PASSES is unset, so no rotation is kept and every boundary runs"
	case cut != nil && !fresh:
		every = fmt.Sprintf("the cut of run %s (commit %s) is open until every scenario passes whole in it", cut.Run, cut.Commit)
	case !fresh:
		every = ""
		for i, s := range chosen {
			if slices.Contains(sampledScenarios, s.name) {
				chosen[i].sample = killSample{every: sampleEvery, remainder: nextRemainder(passes, s.name)}
			}
		}
	}
	plan := newKillPlan(dockerKillGate, chosen, func(s killScenario) string { return s.name }, func(string) killPassKey { return tested }, passes, fresh)
	whole, pass, sampled, weights := 0, 0, []string{}, map[string]int{}
	for i := range plan.scenarios {
		p := &plan.scenarios[i]
		s := &p.scenario
		if s.sample.every != 0 && p.resumed != nil {
			// A whole pass of the same binaries covers every sample; a sampled pass, keyed by
			// its remainder, is never carried over.
			p.why, s.sample = p.why+", a whole pass that covers any sample", killSample{}
		}
		p.key.Mode = s.sample.mode()
		if p.resumed != nil && cut != nil && p.resumed.Run < cut.Run {
			p.resumed, p.why = nil, fmt.Sprintf("runs now: its pass of run %s is older than the cut of run %s", p.resumed.Run, cut.Run)
		}
		if p.resumed == nil && s.sample.every != 0 {
			sampled = append(sampled, s.name)
		}
		whole, pass, weights[s.name] = whole+s.whole(), pass+s.thisPass(), s.thisPass()
		p.why = fmt.Sprintf("%d of %d kills (%s): %s", s.thisPass(), s.whole(), cmp.Or(s.sample.mode(), "every boundary"), p.why)
	}
	plan.gate.weights = weights
	every = "every boundary: " + cmp.Or(every, "no sampled scenario runs now")
	if len(sampled) > 0 {
		plan.partial = "SAMPLED, not a cut: " + strings.Join(sampled, " and ") + " run one boundary in eight"
		every = plan.partial + ", the remainder rotating so eight passes cover every boundary; a cut runs SOMEWHERE_DOCKER_KILL_FRESH=1"
	}
	plan.why = fmt.Sprintf("%d of %d kills planned, %d%% fewer; %s", pass, whole, (whole-pass)*100/max(whole, 1), every)
	return plan, nil
}

// openCut writes the marker of a cut that run opens among the pass records.
func openCut(passes string, plan dockerPlan) error {
	return writePass(passes, killPass{Key: killPassKey{Scenario: "cut"}, Run: plan.run, Commit: plan.commit, At: time.Now().UTC()})
}

// closeCut removes an open cut's marker once every scenario of the gate has a whole pass of
// what this run tests from a run of the cut, and answers whether it closed one.
func closeCut(passes string, tested killPassKey) (bool, error) {
	if passes == "" {
		return false, nil
	}
	cut, err := readPass(passes, "cut")
	if cut == nil || err != nil {
		return false, err
	}
	for _, s := range killScenarios {
		key := tested
		key.Scenario, key.Mode = s.name, ""
		if pass, _ := resumeFrom(passes, key, "", false); pass == nil || pass.Run < cut.Run {
			return false, nil
		}
	}
	return true, forgetPass(passes, "cut")
}

// startScenario forgets the scenario's record before it runs whole, so it stands on its new
// rows alone. A sampled record is never carried over and is kept, so a failed sampled run
// repeats its remainder.
func startScenario(passes string, s killScenario) error {
	if passes == "" || s.sample.every != 0 {
		return nil
	}
	return forgetPass(passes, s.name)
}

// dropPass forgets the scenario's record if run wrote it.
func dropPass(passes, scenario, run string) error {
	if pass, err := readPass(passes, scenario); passes == "" || pass == nil || pass.Run != run || err != nil {
		return err
	}
	return forgetPass(passes, scenario)
}

// endedAt is the row a stopped scenario ended at: its first failed one, which a breach read at
// a later restart can make an earlier row than the last that ran.
func endedAt(rows []killRow, stopped string) string {
	if i := slices.IndexFunc(rows, func(r killRow) bool { return r.Verdict != "pass" }); stopped != "" && i >= 0 {
		return rows[i].Death
	}
	return stopped
}

// killStep is one row a scenario plans: its death and the run that judges it.
type killStep struct {
	death string
	run   func()
}

// runRows runs the steps in order and ends after the first one when failed answers true. It
// answers that row's death, or empty, and the deaths of the rows it did not run.
func runRows(steps []killStep, failed func() bool) (string, []string) {
	for i, step := range steps {
		step.run()
		if failed() {
			var notRun []string
			for _, later := range steps[i+1:] {
				notRun = append(notRun, later.death)
			}
			return step.death, notRun
		}
	}
	return "", nil
}

// breachLine is a breach of a Commit invariant or an action property as a debug forged's
// kernel panics with it, a line each (core/kernel/src/invariant.rs, Breach's Display): the
// driver thread stops and the daemon exits. A release or gates build checks nothing.
var breachLine = regexp.MustCompile(`(?m)^invariant ([a-z][a-z0-9_]*): .+$`)

func invariantBreaches(stderr string) []string { return breachLine.FindAllString(stderr, -1) }

// killBreach is a breach line and the death of the row whose daemon printed it.
type killBreach struct{ daemon, line string }

// started marks the daemon that starts now as the row death's, its standard error unread.
func (d *killDriver) started(death string) { d.daemon, d.read = death, 0 }

// readStderr keeps the breaches in the whole lines of the daemon's standard error it has not
// read, so a second read of the same daemon adds only what it printed since.
func (d *killDriver) readStderr(stderr string) {
	end := max(strings.LastIndexByte(stderr, '\n')+1, d.read)
	for _, line := range invariantBreaches(stderr[d.read:end]) {
		d.breaches = append(d.breaches, killBreach{d.daemon, line})
	}
	d.read = end
}

// collect kills the daemon and reads its standard error, which nothing writes once it has
// exited.
func (d *killDriver) collect() {
	d.h.Kill()
	d.readStderr(d.h.Stderr())
}

// judgeBreaches fails the row of each breach not judged yet, or adds one for a daemon whose
// row was never written, such as the dry run's.
func (d *killDriver) judgeBreaches(s killScenario) {
	for _, b := range d.breaches[d.judged:] {
		if d.t != nil {
			d.t.Errorf("%s %s: %s", s.name, b.daemon, b.line)
		}
		if i := slices.IndexFunc(d.rows, func(r killRow) bool { return r.Death == b.daemon }); i >= 0 {
			d.rows[i].Verdict = "FAIL: " + b.line + "; " + d.rows[i].Verdict
		} else {
			d.rows = append(d.rows, killRow{Scenario: s.name, Capability: s.capability, Death: b.daemon, Verdict: "FAIL: " + b.line})
		}
	}
	d.judged = len(d.breaches)
}

// The plan without a daemon or a container: SOMEWHERE_DOCKER_KILL_PLAN=1, with the gate's own
// SOMEWHERE_DOCKER_KILL_ONLY, SOMEWHERE_DOCKER_KILL_FRESH and SOMEWHERE_DOCKER_KILL_PASSES. It reads the
// pass records and writes nothing; it reads no binary, so it does not say what carries over.
func TestTheDockerKillGatesPlan(t *testing.T) {
	if os.Getenv("SOMEWHERE_DOCKER_KILL_PLAN") != "1" {
		t.Skip("SOMEWHERE_DOCKER_KILL_PLAN=1 prints the live Docker kill gate's plan")
	}
	plan, err := dockerKillPlan(os.Getenv("SOMEWHERE_DOCKER_KILL_ONLY"), os.Getenv("SOMEWHERE_DOCKER_KILL_PASSES"), os.Getenv("SOMEWHERE_DOCKER_KILL_FRESH") == "1", killPassKey{Harness: "not read by the plan"})
	if err != nil {
		t.Fatal(err)
	}
	plan.announce()
}
