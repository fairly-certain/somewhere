package baseinputs

import (
	"slices"
	"strings"
	"testing"
)

func TestRefreshTargetsDefaultsEmptyWithoutRegisteredPack(t *testing.T) {
	RegisterRefreshTargets(nil)
	if got := RefreshTargets(); len(got) != 0 {
		t.Fatalf("expected empty default refresh targets without pack registration, got %+v", got)
	}
}

func TestRefreshPlannerRequiresMatchingInputsAndActualOutputs(t *testing.T) {
	targets := []RefreshTarget{
		{Name: "app-core", Repository: "backends/app-core", Command: "build app-core", Outputs: []string{"build/classes"}, AlwaysSelect: true},
		{Name: "web", Repository: "frontends/web", Command: "build web", Outputs: []string{"node_modules/.modules.yaml"}, AlwaysSelect: true},
		{Name: "assessment", Repository: "backends/services/assessment-service", Libraries: []string{"backends/libraries/common"}, Command: "build assessment", Outputs: []string{"build/libs/*.jar"}},
	}
	RegisterRefreshTargets(func() []RefreshTarget { return targets })
	t.Cleanup(func() { RegisterRefreshTargets(nil) })

	revisions := []RemoteRevision{
		{Revision: Revision{Path: "backends/app-core", Branch: "master", Commit: strings.Repeat("1", 40)}},
		{Revision: Revision{Path: "backends/libraries/common", Branch: "master", Commit: strings.Repeat("2", 40)}},
		{Revision: Revision{Path: "backends/services/assessment-service", Branch: "master", Commit: strings.Repeat("4", 40)}},
		{Revision: Revision{Path: "backends/services/unrelated-domain", Branch: "master", Commit: strings.Repeat("5", 40)}},
	}
	initial := PlanRefreshBuilds(revisions, []string{"backends/services/assessment-service"}, "original JDK and provisioning", nil, nil)
	var receipts []BuildReceipt
	outputs := map[string]string{}
	for _, target := range initial {
		outputs[target.Name] = "actual captured output digest"
		receipts = append(receipts, BuildReceipt{Target: target.Name, Fingerprint: target.Fingerprint, Outcome: "ok", Output: outputs[target.Name]})
	}
	for _, target := range PlanRefreshBuilds(revisions, nil, "original JDK and provisioning", receipts, outputs) {
		if target.Action != "reuse" {
			t.Fatal("unchanged valid output rebuilt", target)
		}
	}
	delete(outputs, "app-core")
	plan := PlanRefreshBuilds(revisions, nil, "original JDK and provisioning", receipts, outputs)
	if plan[0].Action != "build" {
		t.Fatal("missing compiled output was reused", plan)
	}
	outputs["app-core"] = "actual captured output digest"
	action := func(plan []RefreshTarget, name string) string {
		i := slices.IndexFunc(plan, func(p RefreshTarget) bool { return p.Name == name })
		if i < 0 {
			return "unplanned"
		}
		return plan[i].Action
	}
	// A repository no target declares rebuilds nothing.
	revisions[3].Commit = strings.Repeat("6", 40)
	plan = PlanRefreshBuilds(revisions, []string{"backends/services/unrelated-domain"}, "original JDK and provisioning", receipts, outputs)
	if slices.ContainsFunc(plan, func(p RefreshTarget) bool { return p.Action != "reuse" }) {
		t.Fatal("an undeclared repository invalidated a build", plan)
	}
	// A declared library rebuilds the services that declare it, and not app-core.
	revisions[1].Commit = strings.Repeat("3", 40)
	plan = PlanRefreshBuilds(revisions, []string{"backends/libraries/common"}, "original JDK and provisioning", receipts, outputs)
	if action(plan, "assessment") != "build" || action(plan, "app-core") != "reuse" {
		t.Fatal("a library change did not follow the declared libraries", plan)
	}
	plan = PlanRefreshBuilds(revisions, nil, "changed JDK", receipts, outputs)
	if slices.ContainsFunc(plan, func(p RefreshTarget) bool { return p.Action == "reuse" }) {
		t.Fatal("changed toolchain reused an old output", plan)
	}
}
