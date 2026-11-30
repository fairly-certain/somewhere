package gates_test

import (
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

// fakeGate is a gate of the shared run with weights for four scenarios.
var fakeGate = liveGate{
	title: "a fake gate", recordEnv: "SOMEWHERE_FAKE_RECORD", column: "Truth", parallelEnv: "SOMEWHERE_FAKE_PARALLEL",
	freshEnv: "SOMEWHERE_FAKE_FRESH", passesEnv: "SOMEWHERE_FAKE_PASSES",
	weights: map[string]int{"a": 1, "b": 40, "c": 20, "d": 30},
}

// The workers run each scenario not carried over once, never more at once than the width,
// and start the longest first when there is more than one; a carried-over scenario never
// runs and its result is its pass.
func TestTheWorkersRunEachScenarioOnceWithinTheWidth(t *testing.T) {
	for _, width := range []int{1, 2, 4} {
		plan := killPlan[string]{gate: fakeGate, parallel: width}
		earlier := &killPass{Run: "r0", Rows: []killRow{{Scenario: "c", Verdict: "pass"}}, Notes: "c's notes"}
		for _, name := range []string{"a", "b", "c", "d"} {
			p := killPlanned[string]{name: name, scenario: name}
			if name == "c" {
				p.resumed = earlier
			}
			plan.scenarios = append(plan.scenarios, p)
		}
		results := make([]killResult, len(plan.scenarios))
		var mu sync.Mutex
		var started []string
		var running atomic.Int32
		synctest.Test(t, func(*testing.T) { // The first to start counts those running once all that can have.
			release := make(chan struct{})
			plan.each(t, results, func(t *testing.T, p killPlanned[string], result *killResult) {
				t.Helper()
				mu.Lock()
				started = append(started, p.name)
				first := len(started) == 1
				mu.Unlock()
				if running.Add(1); first {
					synctest.Wait()
					if got := running.Load(); got != int32(min(width, 3)) {
						t.Errorf("width %d: %d ran at once", width, got)
					}
					close(release)
				}
				<-release
				running.Add(-1)
				*result = killResult{started: true, complete: true, rows: []killRow{{Scenario: p.name, Verdict: "pass"}}}
			})
		})
		if slices.Contains(started, "c") || len(started) != 3 {
			t.Fatalf("width %d: ran %v; c is carried over", width, started)
		}
		want := []string{"a", "b", "d"}
		if width > 1 {
			want = []string{"b", "d", "a"}
		}
		// At once, the first width to start are the longest, in whichever order their workers
		// reached them.
		first := slices.Clone(started[:min(width, len(started))])
		slices.Sort(first)
		head := slices.Clone(want[:min(width, len(want))])
		slices.Sort(head)
		if width == 1 && !slices.Equal(started, want) || width > 1 && !slices.Equal(first, head) {
			t.Fatalf("width %d: started %v, want %v", width, started, want)
		}
		if results[2].resumed != earlier || len(results[2].rows) != 1 || results[2].notes != "c's notes" {
			t.Fatalf("width %d: the carried-over result %+v", width, results[2])
		}
		for _, i := range []int{0, 1, 3} {
			if !results[i].complete || results[i].resumed != nil {
				t.Fatalf("width %d: %s's result %+v", width, plan.scenarios[i].name, results[i])
			}
		}
	}
}

// A pass is written only when the test did not fail and every row passed, with its notes, and
// a key prints each part it holds with digests shortened.
func TestAPassIsKeptOnlyForAScenarioThatPassedWhole(t *testing.T) {
	dir := t.TempDir()
	plan := killPlan[string]{gate: fakeGate, run: "r1", passes: dir}
	key := killPassKey{Scenario: "a", Harness: strings.Repeat("1", 64), Gate: strings.Repeat("2", 64), CLI: strings.Repeat("3", 64), Runtime: "binary sha256 " + strings.Repeat("4", 64) + ", protocol 1, registry schema 72, registry r"}
	p := killPlanned[string]{name: "a", key: key}
	plan.keepPass(t, p, []killRow{{Verdict: "pass"}, {Verdict: "FAIL: two launches"}}, "")
	if pass, _ := resumeFrom(dir, key, "SOMEWHERE_FAKE_FRESH", false); pass != nil {
		t.Fatal("a scenario with a failed row left a pass")
	}
	plan.keepPass(t, p, nil, "")
	if pass, _ := resumeFrom(dir, key, "SOMEWHERE_FAKE_FRESH", false); pass != nil {
		t.Fatal("a scenario with no rows left a pass")
	}
	plan.keepPass(t, p, []killRow{{Verdict: "pass"}}, "no other machine's launch changed")
	pass, why := resumeFrom(dir, key, "SOMEWHERE_FAKE_FRESH", false)
	if pass == nil || pass.Notes != "no other machine's launch changed" {
		t.Fatalf("a whole pass: %v %q", pass, why)
	}
	if want := "the same forged-harness, gate test binary, forge CLI and Firecracker runtime passed all 1 kills"; !strings.Contains(why, want) {
		t.Fatalf("the carried-over text %q does not name what the key holds: %q", why, want)
	}
	if got, want := key.String(), "forged-harness 111111111111; gate test binary 222222222222; forge CLI 333333333333; Firecracker runtime binary sha256 444444444444, protocol 1, registry schema 72, registry r"; got != want {
		t.Fatalf("the key prints as %q, want %q", got, want)
	}
	if !allPassed(false, nil) || allPassed(true, []killRow{{Verdict: "pass"}}) {
		t.Fatal("allPassed")
	}
}

// The width rule: the setting when given; by default CPUs, memory, disk above its headroom and
// the ceiling, the least of them.
func TestTheWidthRuleTakesTheLeastTheHostCarries(t *testing.T) {
	rule := widthRule{env: "SOMEWHERE_FAKE_PARALLEL", memory: 4 << 30, disk: 32 << 30, headroom: 64 << 30, most: 4}
	for _, c := range []struct {
		env             string
		cpus            int
		available, free uint64
		want            int
		why             string
	}{
		{"1", 16, 59 << 30, 516 << 30, 1, "as SOMEWHERE_FAKE_PARALLEL sets"},
		{"", 16, 59 << 30, 516 << 30, 4, "CPUs"},
		{"", 64, 1 << 40, 1 << 40, 4, "ceiling"},
		{"", 16, 10 << 30, 516 << 30, 2, "available memory"},
		{"", 16, 59 << 30, 130 << 30, 2, "GiB free"},
		{"", 16, 59 << 30, 60 << 30, 1, "GiB free"},
		{"", 8, 0, 0, 2, "CPUs"},
	} {
		got, why, err := rule.width(c.env, c.cpus, c.available, c.free)
		if err != nil || got != c.want || !strings.Contains(why, c.why) {
			t.Errorf("width(%q, %d, %d, %d) = %d %q %v, want %d (%s)", c.env, c.cpus, c.available>>30, c.free>>30, got, why, err, c.want, c.why)
		}
	}
	if _, _, err := rule.width("0", 16, 0, 0); err == nil || !strings.Contains(err.Error(), "SOMEWHERE_FAKE_PARALLEL") {
		t.Fatalf("a width of 0 was taken: %v", err)
	}
}
