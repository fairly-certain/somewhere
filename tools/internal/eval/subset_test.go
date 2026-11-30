package eval

import (
	"slices"
	"testing"
)

func TestSubsetAcceptsAResolvedTargetArgument(t *testing.T) {
	want := map[string]any{"namespace": "ns-20", "apps": []any{"api"}}
	targets := Oracle{Target: "staging/ns-20", Arguments: map[string]map[string]any{"deploy.plan.v1": want}}.targetArguments()
	for _, got := range []map[string]any{
		{"namespace": "ns-20", "apps": []any{"api"}},
		{"namespace": "staging/ns-20", "apps": []any{"api"}},
	} {
		if !subset(want, got, targets) {
			t.Errorf("%v should satisfy %v", got, want)
		}
	}
	for _, got := range []map[string]any{
		{"namespace": "staging/ns-21", "apps": []any{"api"}},
		{"namespace": "ns-20", "apps": []any{"frontend"}},
		{"apps": []any{"api"}},
	} {
		if subset(want, got, targets) {
			t.Errorf("%v should not satisfy %v", got, want)
		}
	}
	// The oracle may itself write the qualified form.
	if !subset(map[string]any{"machine": "apple/int-9400"}, map[string]any{"machine": "int-9400"}, []string{"machine"}) {
		t.Error("a bare machine name should satisfy the oracle's qualified one")
	}
}

// The members that name a target come from the oracle's arguments, whatever their noun:
// a family whose target is a bucket needs no harness change, and a member that names
// something else is not one.
func TestTargetArgumentsComeFromTheOracle(t *testing.T) {
	o := Oracle{Target: "s3/eval-artifacts", Arguments: map[string]map[string]any{
		"storage.bucket.empty.v1": {"bucket": "eval-artifacts", "prefix": "runs/"},
		"storage.object.read.v1":  {"store": "s3/eval-artifacts", "key": "runs/1.json"},
		"machine.start.v1":        {"machine": "apple/int-1"},
	}}
	if got := o.targetArguments(); !slices.Equal(got, []string{"bucket", "store"}) {
		t.Fatalf("target arguments %v", got)
	}
	if !subset(map[string]any{"bucket": "eval-artifacts"}, map[string]any{"bucket": "s3/eval-artifacts"}, o.targetArguments()) {
		t.Error("a qualified bucket should satisfy the oracle's bare one")
	}
	if subset(map[string]any{"prefix": "runs/"}, map[string]any{"prefix": "s3/runs/"}, o.targetArguments()) {
		t.Error("a member that names no target took the resolved-target rule")
	}
	// Every shipped task names its target in a member, and the machine and QA tasks find
	// the members they always used.
	tasks, _, err := Tasks()
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range tasks {
		got := task.Oracle.targetArguments()
		if len(got) != 1 || (got[0] != "machine" && got[0] != "namespace") {
			t.Errorf("%s: target arguments %v", task.Name, got)
		}
	}
}
