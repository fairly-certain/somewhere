package contracttest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

type compatIndex struct {
	SchemaVersion          int           `json:"schema_version"`
	CurrentContractVersion int           `json:"current_contract_version"`
	Fixtures               []compatEntry `json:"fixtures"`
}

type compatEntry struct {
	File              string `json:"file"`
	Tier              string `json:"tier"`
	Schema            string `json:"schema"`
	Target            string `json:"target"`
	ExpectWarnings    bool   `json:"expect_warnings"`
	ExpectErrorReason string `json:"expect_error_reason"`
	Description       string `json:"description"`
}

func readCompatIndex(t *testing.T) compatIndex {
	t.Helper()
	path := filepath.Join(Dir(), "compat", "index.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read compat index: %v", err)
	}
	var idx compatIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		t.Fatalf("parse compat index: %v", err)
	}
	return idx
}

func readCompatFixture(t *testing.T, file string) []byte {
	t.Helper()
	path := filepath.Join(Dir(), "compat", file)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", file, err)
	}
	return data
}

func TestCompatFixtures(t *testing.T) {
	idx := readCompatIndex(t)
	if idx.SchemaVersion != 1 {
		t.Fatalf("schema_version = %d, want 1", idx.SchemaVersion)
	}
	if idx.CurrentContractVersion != int(contract.ContractVersionV9) {
		t.Fatalf("current_contract_version = %d, want %d", idx.CurrentContractVersion, contract.ContractVersionV9)
	}
	if len(idx.Fixtures) == 0 {
		t.Fatal("compat index has no fixtures")
	}

	listed := map[string]bool{}
	for _, entry := range idx.Fixtures {
		switch entry.Tier {
		case "n_minus_1", "n", "n_plus_1":
		default:
			t.Fatalf("%s: unexpected tier %q", entry.File, entry.Tier)
		}
		if listed[entry.File] {
			t.Fatalf("duplicate fixture entry %q", entry.File)
		}
		listed[entry.File] = true

		data := readCompatFixture(t, entry.File)
		switch entry.Schema {
		case "View":
			var view contract.View
			if err := json.Unmarshal(data, &view); err != nil {
				t.Fatalf("%s decode View: %v", entry.File, err)
			}
			if view.ContractVersion != contract.ContractVersionV9 {
				t.Fatalf("%s contract_version = %d, want %d", entry.File, view.ContractVersion, contract.ContractVersionV9)
			}
			if view.View == "" {
				t.Fatalf("%s decoded empty view name", entry.File)
			}
		case "Operation":
			var op contract.Operation
			if err := json.Unmarshal(data, &op); err != nil {
				t.Fatalf("%s decode Operation: %v", entry.File, err)
			}
			if op.ContractVersion != contract.ContractVersionV9 {
				t.Fatalf("%s contract_version = %d, want %d", entry.File, op.ContractVersion, contract.ContractVersionV9)
			}
			if op.ID == "" {
				t.Fatalf("%s decoded empty operation ID", entry.File)
			}
		case "ErrorResponse":
			var errResp contract.ErrorResponse
			if err := json.Unmarshal(data, &errResp); err != nil {
				t.Fatalf("%s decode ErrorResponse: %v", entry.File, err)
			}
			if errResp.ContractVersion != contract.ContractVersionV9 {
				t.Fatalf("%s contract_version = %d, want %d", entry.File, errResp.ContractVersion, contract.ContractVersionV9)
			}
			if errResp.Error.Message == "" {
				t.Fatalf("%s decoded empty error message", entry.File)
			}
		case "Health":
			var health contract.Health
			if err := json.Unmarshal(data, &health); err != nil {
				t.Fatalf("%s decode Health: %v", entry.File, err)
			}
			if !health.Ok {
				t.Fatalf("%s expected ok=true", entry.File)
			}
		case "BundleManifest":
			var manifest contract.BundleManifest
			if err := json.Unmarshal(data, &manifest); err != nil {
				t.Fatalf("%s decode BundleManifest: %v", entry.File, err)
			}
			if manifest.Bundle == "" {
				t.Fatalf("%s decoded empty bundle name", entry.File)
			}
			if entry.ExpectErrorReason == "SW_MANIFEST_FEATURE_UNSUPPORTED" {
				if manifest.RequiredHostFeatures == nil || len(*manifest.RequiredHostFeatures) == 0 {
					t.Fatalf("%s expected required_host_features to be populated", entry.File)
				}
			}
		default:
			t.Fatalf("%s: unknown schema %q", entry.File, entry.Schema)
		}
	}

	entries, err := os.ReadDir(filepath.Join(Dir(), "compat"))
	if err != nil {
		t.Fatalf("readdir compat: %v", err)
	}
	for _, de := range entries {
		if de.Name() == "index.json" {
			continue
		}
		if !listed[de.Name()] {
			t.Fatalf("unindexed file in contract/compat: %s", de.Name())
		}
	}
}

func extractDaemonAPI(t *testing.T, data []byte) *contract.APIRange {
	t.Helper()
	var view struct {
		Rows []struct {
			Current *struct {
				API *contract.APIRange `json:"api"`
			} `json:"current"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(data, &view); err != nil {
		t.Fatalf("unmarshal daemon view: %v", err)
	}
	if len(view.Rows) == 0 || view.Rows[0].Current == nil {
		t.Fatal("daemon view missing current row")
	}
	return view.Rows[0].Current.API
}

func TestCompatSkewAndLenientRows(t *testing.T) {
	v9API := extractDaemonAPI(t, readCompatFixture(t, "v9-view-daemon.json"))
	aligned := contract.AssessDaemonSkew(int(contract.ContractVersionV9), int(contract.ContractVersionV9), v9API)
	if aligned.Direction != contract.SkewAligned || aligned.SyncCommand != "" {
		t.Fatalf("v9 daemon skew = %+v, want SkewAligned with empty SyncCommand", aligned)
	}

	v10API := extractDaemonAPI(t, readCompatFixture(t, "v10-view-daemon-ahead.json"))
	ahead := contract.AssessDaemonSkew(int(contract.ContractVersionV9), int(contract.ContractVersionV9), v10API)
	if ahead.Direction != contract.SkewDaemonAhead || ahead.SyncCommand != contract.SyncCommand {
		t.Fatalf("v10 daemon skew = %+v, want SkewDaemonAhead with %q", ahead, contract.SyncCommand)
	}

	behind := contract.AssessDaemonSkew(9, 10, &contract.APIRange{Min: 8, Max: 9})
	if behind.Direction != contract.SkewDaemonBehind || behind.SyncCommand != contract.SyncCommand {
		t.Fatalf("behind skew = %+v, want SkewDaemonBehind", behind)
	}

	for _, tc := range []struct {
		name string
		cMin int
		cMax int
		api  *contract.APIRange
	}{
		{"too_new", 9, 9, &contract.APIRange{Min: 10, Max: 11}},
		{"too_old", 9, 9, &contract.APIRange{Min: 7, Max: 8}},
		{"inverted", 9, 9, &contract.APIRange{Min: 10, Max: 9}},
	} {
		got := contract.AssessDaemonSkew(tc.cMin, tc.cMax, tc.api)
		if got.Direction != contract.SkewIncompatible || got.SyncCommand != contract.SyncCommand {
			t.Fatalf("%s skew = %+v, want SkewIncompatible", tc.name, got)
		}
	}

	if absent := contract.AssessDaemonSkew(9, 9, nil); absent.Direction != contract.SkewAligned || absent.SyncCommand != "" {
		t.Fatalf("absent api skew = %+v, want SkewAligned", absent)
	}

	// Lenient View row decoding on v10-view-updates-extra.json plus unreadable/unknown-format rows.
	var rawView struct {
		Rows []json.RawMessage `json:"rows"`
	}
	if err := json.Unmarshal(readCompatFixture(t, "v10-view-updates-extra.json"), &rawView); err != nil {
		t.Fatalf("parse v9-view-updates-extra rows: %v", err)
	}
	type updatesEnvelope struct {
		Key     string `json:"key"`
		Current struct {
			Kind string `json:"kind"`
		} `json:"current"`
	}
	validRows, skipped, warnings := contract.DecodeViewRowsLenient[updatesEnvelope](rawView.Rows)
	if skipped != 0 || len(warnings) != 0 || len(validRows) != len(rawView.Rows) {
		t.Fatalf("clean v9 rows: got len=%d skipped=%d warnings=%v", len(validRows), skipped, warnings)
	}

	mixed := append([]json.RawMessage{}, rawView.Rows...)
	mixed = append(mixed,
		json.RawMessage(`"unexpected-scalar-row"`),
		json.RawMessage(`{"key": 42}`),
		json.RawMessage(`null`),
	)
	decoded, skipped, warnings := contract.DecodeViewRowsLenient[updatesEnvelope](mixed)
	if len(decoded) != len(rawView.Rows) {
		t.Fatalf("decoded %d valid rows, want %d", len(decoded), len(rawView.Rows))
	}
	if skipped != 3 || len(warnings) != 3 {
		t.Fatalf("skipped=%d warnings=%v, want 3 skipped with 3 warnings", skipped, warnings)
	}
}
