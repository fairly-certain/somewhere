package baseinputs

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// This receipt is an input from the build executor, not a simulated database
// completion. These tests own only approval binding and immutable publication.
func dataApprovalInput(t *testing.T, request BuildRequest) (PreparedBuild, []byte) {
	t.Helper()
	plan := BuildPlan{Schema: 1, InputsSHA256: strings.Repeat("a", 64), Spec: request}
	cfg, err := buildConfiguration(plan)
	if err != nil {
		t.Fatal(err)
	}
	data, err := canonicalPlan(plan)
	if err != nil {
		t.Fatal(err)
	}
	build := PreparedBuild{SHA256: sum(data), Plan: plan}
	started := time.Date(2026, 10, 29, 0, 0, 0, 0, time.UTC)
	// Public tool output from the native builder. This external receipt input
	// catches output-format and missing-observation changes independently of
	// the executor's probe inventory.
	observed, err := os.ReadFile(filepath.Join("testdata", "build-versions.json"))
	if err != nil {
		t.Fatal(err)
	}
	var versions map[string]string
	if err := json.Unmarshal(observed, &versions); err != nil {
		t.Fatal(err)
	}
	result := BuildResult{Schema: 1, PlanSHA256: build.SHA256, InputsSHA256: plan.InputsSHA256, CompanionSHA256: plan.Spec.CompanionSHA256, ConfigurationSHA256: sum(cfg.Guest().Document()), Target: plan.Spec.Target, GuestBootID: "27be6caa-7b9d-46a7-9b1e-bc445f4de850", StartedAt: started, CompletedAt: started.Add(time.Minute), Log: "/home/user/stack/.forge-base-inputs/build-fixture.log", Versions: versions, DatabasePolicy: "defer"}
	receipt, err := canonicalPlan(result)
	if err != nil {
		t.Fatal(err)
	}
	return build, receipt
}

func TestDataApprovalBindsCompletedBuildAndPreservesExactReplay(t *testing.T) {
	build, receipt := dataApprovalInput(t, exactBuildRequest(t))
	directory := filepath.Join(t.TempDir(), "data")
	companion := strings.Repeat("b", 64)
	prepared, err := PrepareData(t.Context(), directory, build, receipt, companion)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Plan.DatabaseHost != "172.31.240.1" || prepared.Plan.DatabasePort != 5432 || prepared.Plan.BuildResultSHA256 != sum(receipt) || prepared.Plan.CompanionSHA256 != companion {
		t.Fatalf("approval lost the selected route or receipt: %+v", prepared)
	}
	again, err := PrepareData(t.Context(), directory, build, receipt, companion)
	if err != nil || !reflect.DeepEqual(prepared, again) {
		t.Fatal("identical retry changed the approval", err)
	}
	loaded, err := LoadData(t.Context(), directory, prepared.SHA256)
	if err != nil || !reflect.DeepEqual(prepared, loaded) {
		t.Fatal("passive verification lost the approval", err)
	}
	if _, err := PrepareData(t.Context(), directory, build, receipt, strings.Repeat("c", 64)); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatal("a changed executor replaced the approval", err)
	}
	data, err := os.ReadFile(filepath.Join(directory, dataPlanName))
	if err != nil || sum(data) != prepared.SHA256 {
		t.Fatal("refused retry changed retained bytes", err)
	}
	if _, err := LoadData(t.Context(), directory, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "approved bytes") {
		t.Fatal("consumer accepted another approval", err)
	}
	// A caller cannot redirect the database by changing the document and approving its
	// new raw hash: its route must still derive from the embedded build.
	changed := bytes.Replace(data, []byte(`"database_host": "172.31.240.1"`), []byte(`"database_host": "10.232.1.1"`), 1)
	if bytes.Equal(changed, data) {
		t.Fatal("route mutation did not reach the data plan")
	}
	path := filepath.Join(directory, dataPlanName)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, changed, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadData(t.Context(), directory, sum(changed)); err == nil || !strings.Contains(err.Error(), "data route differs") {
		t.Fatal("consumer accepted a route outside the selected Forge gateway", err)
	}
}

func TestLegacyDataApprovalRemainsInspectableButRequiresNewExecutionApproval(t *testing.T) {
	build, receipt := dataApprovalInput(t, exactBuildRequest(t))
	prepared, err := PrepareData(t.Context(), filepath.Join(t.TempDir(), "current"), build, receipt, strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDataExecution(prepared); err != nil {
		t.Fatal("current schema policy was not executable", err)
	}
	legacy := prepared.Plan
	legacy.SchemaPolicy = ""
	data, err := canonicalPlan(legacy)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(t.TempDir(), "legacy")
	approved, err := publishPlan(t.Context(), directory, dataPlanName, data)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := LoadData(t.Context(), directory, approved)
	if err != nil || checked.Plan.SchemaPolicy != "" || checked.SHA256 != sum(data) {
		t.Fatal("passive inspection reinterpreted the retained legacy approval", err)
	}
	if err := ValidateDataExecution(checked); err == nil || !strings.Contains(err.Error(), "new approval") {
		t.Fatal("new schema semantics reused an approval that did not declare them", err)
	}
}

func TestDataApprovalRefusesUnboundOrIncompleteResultsBeforeWriting(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*BuildResult)
	}{
		{"root", func(r *BuildResult) { r.Target.RootGUID = "98765" }},
		{"guest", func(r *BuildResult) { r.Target.GuestMachineID = strings.Repeat("f", 32) }},
		{"build", func(r *BuildResult) { r.PlanSHA256 = strings.Repeat("d", 64) }},
		{"inputs", func(r *BuildResult) { r.InputsSHA256 = strings.Repeat("d", 64) }},
		{"configuration", func(r *BuildResult) { r.ConfigurationSHA256 = strings.Repeat("d", 64) }},
		{"unfinished", func(r *BuildResult) { r.CompletedAt = time.Time{} }},
		{"database policy", func(r *BuildResult) { r.DatabasePolicy = "fetched" }},
		{"no versions", func(r *BuildResult) { r.Versions = nil }},
		{"missing observation", func(r *BuildResult) { delete(r.Versions, "java:21.0.12-amzn") }},
		{"wrong version", func(r *BuildResult) { r.Versions["node:26.13.0"] = "v22.23.4" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build, receipt := dataApprovalInput(t, exactBuildRequest(t))
			var result BuildResult
			if err := decode(receipt, &result); err != nil {
				t.Fatal(err)
			}
			tc.edit(&result)
			changed, err := canonicalPlan(result)
			if err != nil {
				t.Fatal(err)
			}
			directory := filepath.Join(t.TempDir(), "data")
			if _, err := PrepareData(t.Context(), directory, build, changed, strings.Repeat("b", 64)); err == nil {
				t.Fatal("accepted a receipt outside the selected completed build")
			}
			if _, err := os.Lstat(directory); !os.IsNotExist(err) {
				t.Fatal("refused receipt wrote an approval directory", err)
			}
		})
	}
}

func TestDataApprovalRefusesRemoteLocalTargetBeforePublication(t *testing.T) {
	request := exactBuildRequest(t)
	request.GuestSettings["database.local_host"] = "qa.example.test"
	build, receipt := dataApprovalInput(t, request)
	directory := filepath.Join(t.TempDir(), "data")
	_, err := PrepareData(t.Context(), directory, build, receipt, strings.Repeat("b", 64))
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatal("approval did not reach the database owner's local-target proof", err)
	}
	if _, err := os.Lstat(directory); !os.IsNotExist(err) {
		t.Fatal("unsafe target wrote a plan directory", err)
	}
}
