package baseinputs

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

// Real captured Git inputs own this public-file selection contract. Inspection
// is deliberately metadata-only; preparation additionally verifies actual files.
func TestBuildWorkReviewSelectsOnlyCapturedPublicFiles(t *testing.T) {
	sources, _, _ := inputSources(t)
	directory := t.TempDir()
	inputDir, planDir := filepath.Join(directory, "inputs"), filepath.Join(directory, "plan")
	checked, err := Capture(t.Context(), sources, inputDir, fixtureBase)
	if err != nil {
		t.Fatal(err)
	}
	request := exactBuildRequest(t)
	prepared, err := PrepareBuild(t.Context(), inputDir, checked.ManifestSHA256, planDir, request)
	if err != nil {
		t.Fatal(err)
	}
	inputs, err := PrepareBuildWork(t.Context(), inputDir, planDir, prepared.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	review, err := InspectBuildWork(inputs, request.CompanionSHA256)
	if err != nil || review.Target.MachineID != request.Target.MachineID || review.BuildSHA256 != prepared.SHA256 || review.SourceSHA256 != checked.ManifestSHA256 {
		t.Fatal("public work lost its actual source binding", err)
	}
	var total int64
	for _, file := range review.Files {
		actual, err := os.ReadFile(filepath.Join(directory, filepath.FromSlash(file.Name)))
		if err != nil || sum(actual) != file.SHA256 || int64(len(actual)) != file.Bytes {
			t.Fatal("review selected bytes outside the approved source set", file.Name, err)
		}
		total += int64(len(actual))
	}
	if total != review.TotalBytes || len(review.Files) != len(checked.Files)+2 {
		t.Fatal("review omitted a producer document or captured input")
	}
	for _, variant := range []string{"file-name", "recipe", "recipe-size", "sensitive-setting", "source-plan", "unknown-input", "verifier"} {
		t.Run(variant, func(t *testing.T) {
			var changed buildWorkMetadata
			_ = json.Unmarshal(inputs.Payload, &changed)
			var manifest Manifest
			_ = json.Unmarshal(changed.SourceManifest, &manifest)
			var plan BuildPlan
			_ = json.Unmarshal(changed.BuildPlan, &plan)
			verifier := request.CompanionSHA256
			switch variant {
			case "file-name":
				manifest.Files[2].Name = "private.env"
			case "recipe-size":
				manifest.Files[1].Bytes++
			case "recipe":
				var sourcePlan Plan
				_ = json.Unmarshal(changed.SourcePlan, &sourcePlan)
				sourcePlan.ProvisionSHA256 = strings.Repeat("a", 64)
				changed.SourcePlan, _ = json.Marshal(sourcePlan)
				manifest.Files[0].Bytes, manifest.Files[0].SHA256 = int64(len(changed.SourcePlan)), sum(changed.SourcePlan)
				manifest.Files[1].SHA256 = sourcePlan.ProvisionSHA256
			case "sensitive-setting":
				plan.Spec.GuestSettings["database.qa_password"] = "private fixture"
			case "source-plan":
				changed.SourcePlan = append(changed.SourcePlan, '\n')
			case "verifier":
				verifier = strings.Repeat("f", 64)
			}
			changed.SourceManifest, _ = json.Marshal(manifest)
			plan.InputsSHA256 = sum(changed.SourceManifest)
			changed.BuildPlan, _ = json.MarshalIndent(plan, "", "  ")
			changed.BuildPlan = append(changed.BuildPlan, '\n')
			changed.BuildSHA256 = sum(changed.BuildPlan)
			payload, _ := json.Marshal(changed)
			if variant == "unknown-input" {
				payload = append(payload[:len(payload)-1], []byte(`,"host_directory":"/private"}`)...)
			}
			bad := basework.Inputs{SHA256: sum(payload), Payload: payload}
			if _, err := InspectBuildWork(bad, verifier); err == nil {
				t.Fatal("review accepted unapproved work", variant)
			}
		})
	}
	private := filepath.Join(inputDir, "private.env")
	if err := os.WriteFile(private, []byte("retained private fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareBuildWork(t.Context(), inputDir, planDir, prepared.SHA256); err == nil {
		t.Fatal("producer approved undeclared source files")
	}
	if data, err := os.ReadFile(private); err != nil || string(data) != "retained private fixture" {
		t.Fatal("refusal removed private source bytes", err)
	}
	if err := os.Remove(private); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(inputDir, bundleName(0))
	originalBundle, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	changedBundle := append(bytes.Clone(originalBundle), []byte("unapproved suffix")...)
	rewriteInput(t, bundle, changedBundle)
	if _, err := InspectBuildWork(inputs, request.CompanionSHA256); err != nil {
		t.Fatal("metadata inspector unexpectedly read caller host paths", err)
	}
	if _, err := PrepareBuildWork(t.Context(), inputDir, planDir, prepared.SHA256); err == nil {
		t.Fatal("producer failed to verify actual bundle bytes")
	}
	if data, err := os.ReadFile(bundle); err != nil || !bytes.Equal(data, changedBundle) {
		t.Fatal("producer repaired changed source bytes", err)
	}
}

// Execution is a declared prior component input here. The actual JSON publisher
// and data-plan owner must agree on the persisted bytes, including the newline.
func TestPublicBuildReceiptDigestMatchesPreparedDataBytes(t *testing.T) {
	sources, _, _ := inputSources(t)
	request := exactBuildRequest(t)
	workspace := t.TempDir()
	inputs, plan := filepath.Join(workspace, "inputs"), filepath.Join(workspace, "plan")
	captured, err := Capture(t.Context(), sources, inputs, fixtureBase)
	if err != nil {
		t.Fatal(err)
	}
	build, err := PrepareBuild(t.Context(), inputs, captured.ManifestSHA256, plan, request)
	if err != nil {
		t.Fatal(err)
	}
	work, err := PrepareBuildWork(t.Context(), inputs, plan, build.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	review, err := InspectBuildWork(work, request.CompanionSHA256)
	if err != nil {
		t.Fatal(err)
	}
	_, declared := dataApprovalInput(t, request)
	var result BuildResult
	if err := decode(declared, &result); err != nil {
		t.Fatal(err)
	}
	result.PlanSHA256, result.InputsSHA256 = build.SHA256, captured.ManifestSHA256
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := privateDirectory(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	receipt, err := saveJSONBytes(root, "build-result.json", result)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := readSmall(root, "build-result.json")
	if err != nil || !bytes.Equal(receipt, actual) {
		t.Fatal("publisher changed the completed-result byte contract", err)
	}
	completed := basework.Result{Schema: 1, InputsSHA256: work.SHA256, BuildSHA256: build.SHA256, ResultSHA256: sum(receipt), Receipt: receipt, GuestBootID: result.GuestBootID, StartedAt: result.StartedAt, CompletedAt: result.CompletedAt}
	dataDirectory := filepath.Join(workspace, "data")
	data, err := PreparePublicData(t.Context(), dataDirectory, work, completed)
	if err != nil || data.Plan.BuildResultSHA256 != sum(receipt) || data.Plan.Build.SHA256 != build.SHA256 || data.Plan.CompanionSHA256 != request.CompanionSHA256 {
		t.Fatal("public build digest cannot bind the prepared local data", err)
	}
	for _, variant := range []string{"legacy-missing-receipt", "changed-bytes", "oversize-receipt", "execution-boot", "execution-start", "execution-completion", "different-build"} {
		t.Run(variant, func(t *testing.T) {
			changed := completed
			switch variant {
			case "legacy-missing-receipt":
				changed.Receipt = nil
				if err := changed.Validate(review); err != nil {
					t.Fatal("historical build evidence stopped being inspectable", err)
				}
			case "changed-bytes":
				changed.Receipt = append(bytes.Clone(receipt), '\n')
			case "oversize-receipt":
				changed.Receipt = bytes.Repeat([]byte{'r'}, 1<<20+1)
				changed.ResultSHA256 = sum(changed.Receipt)
			case "execution-boot":
				changed.GuestBootID = "11111111-2222-3333-4444-555555555555"
			case "execution-start":
				changed.StartedAt = changed.StartedAt.Add(-1)
			case "execution-completion":
				changed.CompletedAt = changed.CompletedAt.Add(1)
			case "different-build":
				foreign := result
				foreign.PlanSHA256 = strings.Repeat("e", 64)
				changed.Receipt, err = canonicalPlan(foreign)
				if err != nil {
					t.Fatal(err)
				}
				changed.ResultSHA256 = sum(changed.Receipt)
			}
			destination := filepath.Join(workspace, variant)
			if _, err := PreparePublicData(t.Context(), destination, work, changed); err == nil {
				t.Fatal("unbound receipt acquired public data authority")
			}
			if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refused receipt created data inputs", err)
			}
		})
	}
	retained, err := LoadData(t.Context(), dataDirectory, data.SHA256)
	if err != nil || retained.Plan.BuildResultSHA256 != sum(receipt) {
		t.Fatal("refused receipts changed the original data approval", err)
	}
}
