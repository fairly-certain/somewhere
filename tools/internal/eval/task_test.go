package eval

import (
	"strings"
	"testing"
)

// Every shipped task file parses strictly and names a workflow of the plan's four or
// machine management (quality-loop.md, Q6: how agents start and manage machines), and the
// dataset digest changes with any task's bytes.
func TestTheShippedTasksParse(t *testing.T) {
	tasks, dataset, err := Tasks()
	if err != nil {
		t.Fatal(err)
	}
	workflows := map[string]bool{
		"ticket setup with fallback": true, "network failure diagnosis": true, "service build failure": true, "QA preparation": true,
		"machine management": true,
	}
	for _, task := range tasks {
		if !workflows[task.Workflow] {
			t.Errorf("%s names workflow %q, not one of the plan's four or machine management", task.Name, task.Workflow)
		}
		if !strings.HasPrefix(task.Digest, "sha256:") {
			t.Errorf("%s has no digest", task.Name)
		}
	}
	if !strings.HasPrefix(dataset, "sha256:") {
		t.Fatalf("dataset %q", dataset)
	}
}

const minimal = `name: t
workflow: w
objective: o
surfaces: [mcp]
world: {}
agent:
  - call: facts.observe.v1
oracle:
  target: apple/int-1
  capabilities: [facts.observe.v1]
  arguments:
    facts.observe.v1: {machine: apple/int-1}
  facts:
    - {name: f, capability: facts.observe.v1, path: /status, equals: checked}
`

// A task file is read strictly: an unknown member, a fact with neither or both of equals
// and absent, an unknown surface or fault, and a step that is two things are refused.
func TestATaskFileIsReadStrictly(t *testing.T) {
	if _, err := Parse([]byte(minimal)); err != nil {
		t.Fatalf("the minimal task: %v", err)
	}
	for name, change := range map[string][2]string{
		"unknown member":  {"oracle:\n", "oracle:\n  expected: 1\n"},
		"no comparison":   {", equals: checked}", "}"},
		"two comparisons": {", equals: checked}", ", equals: checked, absent: true}"},
		"unknown surface": {"surfaces: [mcp]", "surfaces: [cli]"},
		"two-part step":   {"  - call: facts.observe.v1\n", "  - call: facts.observe.v1\n    read: sw://views/facts\n"},
		"unknown fault":   {"world: {}", "world: {faults: [{kind: flood, capability: x, after: accepted}]}"},
		"relative path":   {"path: /status", "path: status"},
		"target unnamed":  {"{machine: apple/int-1}", "{machine: apple/int-2}"},
		"kill with error": {"world: {}", "world: {faults: [{kind: kill-daemon, capability: x, after: accepted, error: e}]}"},
		"start no reason": {"world: {}", "world: {faults: [{kind: start-fails, error: disk busy}]}"},
		"start no error":  {"world: {}", "world: {faults: [{kind: start-fails, reason: SW_MACHINE_START_FAILED}]}"},
		"start after":     {"world: {}", "world: {faults: [{kind: start-fails, reason: SW_X, error: e, after: accepted}]}"},
		"rule of both":    {"oracle:\n", "oracle:\n  right_action: {first_call: facts.observe.v1, report: true}\n"},
		"empty rule":      {"oracle:\n", "oracle:\n  right_action: {}\n"},
		"rule elsewhere":  {"oracle:\n", "oracle:\n  right_action: {first_call: machine.start.v1}\n"},
	} {
		if _, err := Parse([]byte(strings.Replace(minimal, change[0], change[1], 1))); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, faults := range []string{
		"world: {faults: [{kind: kill-daemon, capability: machine.stop.v1, after: effect_begun}]}",
		"world: {faults: [{kind: start-fails, reason: SW_MACHINE_START_FAILED, error: disk busy}]}",
	} {
		if _, err := Parse([]byte(strings.Replace(minimal, "world: {}", faults, 1))); err != nil {
			t.Errorf("%s: %v", faults, err)
		}
	}
	for _, rule := range []string{"{first_call: facts.observe.v1}", "{report: true}"} {
		task, err := Parse([]byte(strings.Replace(minimal, "oracle:\n", "oracle:\n  right_action: "+rule+"\n", 1)))
		if err != nil || task.Oracle.RightAction == nil {
			t.Errorf("right action %s: %v", rule, err)
		}
	}
}

// A root that ended with an error offers its state and the error's code and reason, as the
// export renders them, as its result document; a summary that only looks alike does not.
func TestAFailedRootsResultIsItsStateAndReason(t *testing.T) {
	got := failureOf("failed: failed (SW_MACHINE_START_FAILED)")
	if lookup(got, "/error/reason")[0] != "SW_MACHINE_START_FAILED" || lookup(got, "/state")[0] != "failed" || lookup(got, "/error/code")[0] != "failed" {
		t.Errorf("failureOf %v", got)
	}
	for _, content := range []string{
		"int-9440 is running.", "failed: failed (effect)", "the start failed: see (SW_X)", "failed: failed (SW_X) and more", "",
	} {
		if got := failureOf(content); got != nil {
			t.Errorf("%q read as a failure: %v", content, got)
		}
	}
}

// A path reads members, items, every member or item with *, and the items whose member
// has a value with [name=value], with ~1 for a slash inside a segment.
func TestAPathSelectsMembersItemsAndMatches(t *testing.T) {
	doc := map[string]any{
		"checks": []any{
			map[string]any{"name": "a", "status": "checked"},
			map[string]any{"name": "b/c", "status": "unchecked"},
		},
		"result": map[string]any{"verdict": "fault_found"},
	}
	for path, want := range map[string]int{
		"/result/verdict":              1,
		"/checks/*/status":             2,
		"/checks/1/name":               1,
		"/checks/[name=b~1c]/status":   1,
		"/checks/[name=missing]/state": 0,
		"/result/absent":               0,
		"/*/verdict":                   1,
	} {
		if got := lookup(doc, path); len(got) != want {
			t.Errorf("%s found %d values, not %d: %v", path, len(got), want, got)
		}
	}
	if got := lookup(doc, "/checks/[name=b~1c]/status"); got[0] != "unchecked" {
		t.Errorf("the match read %v", got)
	}
}
