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

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
)

// The result below is declared metadata from an executor. These tests certify
// approval binding and publication, never actual database or application state.
func sealingMetadataInput(t *testing.T) (PreparedData, []byte) {
	t.Helper()
	build, receipt := dataApprovalInput(t, exactBuildRequest(t))
	prepared, err := PrepareData(t.Context(), filepath.Join(t.TempDir(), "data"), build, receipt, strings.Repeat("c", 64))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := buildConfiguration(prepared.Plan.Build.Plan); err != nil {
		t.Fatal(err)
	}
	started := time.Date(2026, 10, 29, 1, 0, 0, 0, time.UTC)
	result := DataResult{Schema: 2, PlanSHA256: prepared.SHA256, Target: build.Plan.Spec.Target, GuestBootID: "26a35f75-cedd-42e5-9df3-bd28e6bfc89f", StartedAt: started, CompletedAt: started.Add(time.Minute), SchemaSHA256: strings.Repeat("d", 64), SchemaNamespaces: []string{"app", "public"}, SourceVersion: "16.fixture", LocalVersion: "16.fixture", Fetch: DataFetchResult{Tenant: 1, Since: "2026-01-01", Fetched: started.Format(time.RFC3339), Tables: []DataTableResult{{Table: "example", Mode: "shared", After: 1, Added: 1}}}}
	encoded, err := canonicalPlan(result)
	if err != nil {
		t.Fatal(err)
	}
	return prepared, encoded
}

func TestSealingApprovalRetainsExactMetadataAndImmutableRetry(t *testing.T) {
	data, receipt := sealingMetadataInput(t)
	directory := filepath.Join(t.TempDir(), "seal")
	prepared, err := PrepareSealingInputs(t.Context(), directory, data, receipt)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Plan.ResultSHA256 != sum(receipt) || !reflect.DeepEqual(prepared.Plan.Data, data) {
		t.Fatal("sealing approval lost original producer evidence", prepared)
	}
	again, err := PrepareSealingInputs(t.Context(), directory, data, receipt)
	if err != nil || !reflect.DeepEqual(prepared, again) {
		t.Fatal("identical retry changed approval", again, err)
	}
	loaded, err := LoadSealingInputs(t.Context(), directory, prepared.SHA256)
	if err != nil || !reflect.DeepEqual(prepared, loaded) {
		t.Fatal("reader changed approval", loaded, err)
	}
	stored, err := os.ReadFile(filepath.Join(directory, sealingPlanName))
	if err != nil || sum(stored) != prepared.SHA256 {
		t.Fatal("stored approval differs", err)
	}
	var result DataResult
	if err := decode(receipt, &result); err != nil {
		t.Fatal(err)
	}
	result.Fetch.Tables[0].After = 2
	result.Fetch.Tables[0].Added = 2
	changed, err := canonicalPlan(result)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareSealingInputs(t.Context(), directory, data, changed); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatal("changed result replaced the approval", err)
	}
	after, err := os.ReadFile(filepath.Join(directory, sealingPlanName))
	if err != nil || !bytes.Equal(after, stored) {
		t.Fatal("refused retry changed existing evidence", err)
	}
	if _, err := LoadSealingInputs(t.Context(), directory, strings.Repeat("f", 64)); err == nil {
		t.Fatal("reader accepted an unrelated approval")
	}
}

func TestSealingApprovalRefusesUnboundOrNonProducerResultsBeforePublication(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*DataResult)
	}{
		{"root", func(r *DataResult) { r.Target.RootGUID = "987654321" }},
		{"approval", func(r *DataResult) { r.PlanSHA256 = strings.Repeat("f", 64) }},
		{"schema provenance", func(r *DataResult) { r.SchemaNamespaces = []string{"other"} }},
		{"partial table", func(r *DataResult) { r.Fetch.Tables[0].Error = "failed" }},
		{"forged skip", func(r *DataResult) {
			r.Fetch.Tables[0] = DataTableResult{Table: "example", Mode: "skipped", Skipped: true, After: 1, Added: 1}
		}},
		{"unfinished", func(r *DataResult) { r.CompletedAt = time.Time{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, receipt := sealingMetadataInput(t)
			var result DataResult
			if err := decode(receipt, &result); err != nil {
				t.Fatal(err)
			}
			tc.edit(&result)
			changed, err := canonicalPlan(result)
			if err != nil {
				t.Fatal(err)
			}
			directory := filepath.Join(t.TempDir(), "seal")
			if _, err := PrepareSealingInputs(t.Context(), directory, data, changed); err == nil {
				t.Fatal("accepted unbound completion metadata")
			}
			if _, err := os.Lstat(directory); !os.IsNotExist(err) {
				t.Fatal("refused result allocated an approval", err)
			}
		})
	}
	data, receipt := sealingMetadataInput(t)
	for _, raw := range [][]byte{append([]byte(" "), receipt...), bytes.Replace(receipt, []byte("{\n"), []byte("{\n  \"qa_password\": \"synthetic\",\n"), 1), bytes.Repeat([]byte("x"), (1<<20)+1)} {
		directory := filepath.Join(t.TempDir(), "seal")
		if _, err := PrepareSealingInputs(t.Context(), directory, data, raw); err == nil {
			t.Fatal("accepted a non-producer document")
		}
		if _, err := os.Lstat(directory); !os.IsNotExist(err) {
			t.Fatal("invalid document allocated an approval", err)
		}
	}
}

// Root sealing reuses data configuration without adopting root's workspace.
func TestSealingDataConfigurationUsesApprovedGuestHome(t *testing.T) {
	data, _ := sealingMetadataInput(t)
	t.Setenv("HOME", "/root")
	t.Setenv("USER", "root")
	cfg, err := buildConfiguration(data.Plan.Build.Plan)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Paths.StackDir != "/home/user/stack" {
		t.Fatal("sealing selected the verifier account workspace", cfg.Paths.StackDir)
	}
}

func TestSealingRuntimeInputsKeepCanonicalBytesAcrossTransportAndReview(t *testing.T) {
	data, raw := sealingMetadataInput(t)
	prepared, err := PrepareSealingInputs(t.Context(), filepath.Join(t.TempDir(), "seal"), data, raw)
	if err != nil {
		t.Fatal(err)
	}
	inputs, err := prepared.RuntimeInputs()
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := canonicalPlan(prepared.Plan)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(inputs)
	if err != nil {
		t.Fatal(err)
	}
	var delivered baseseal.Inputs
	if err := json.Unmarshal(wire, &delivered); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(delivered.Payload, canonical) || delivered.SHA256 != prepared.SHA256 {
		t.Fatal("JSON transport rewrote canonical approval bytes")
	}
	review, err := InspectSealingInputs(delivered)
	if err != nil {
		t.Fatal(err)
	}
	if review.MachineID != strings.Repeat("1", 32) || review.RootID != strings.Repeat("2", 32) || review.RootGUID != "12345" || review.GuestUser != "user" || review.DataPlanSHA256 != data.SHA256 || review.DataResultSHA256 != sum(raw) || review.LocalPort != 5432 || review.LocalVersion != "16.fixture" {
		t.Fatal("review lost approved identities", review)
	}
	for _, changed := range [][]byte{append([]byte(" "), canonical...), bytes.Replace(canonical, []byte("{\n"), []byte("{\n  \"qa_password\": \"synthetic-private\",\n"), 1)} {
		if _, err := InspectSealingInputs(baseseal.Inputs{SHA256: sum(changed), Payload: changed}); err == nil {
			t.Fatal("accepted non-producer or private metadata")
		}
	}
	delivered.SHA256 = strings.Repeat("f", 64)
	if _, err := InspectSealingInputs(delivered); err == nil {
		t.Fatal("review accepted another digest")
	}
}
