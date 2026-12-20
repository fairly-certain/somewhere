package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestPlanHashDeterministicAndCanonical(t *testing.T) {
	t.Parallel()

	p1 := map[string]any{
		"machine":    "boat-dev/app",
		"memory_mib": 8192,
		"metadata":   map[string]any{"b": "2", "a": "1"},
	}
	p2 := map[string]any{
		"metadata":   map[string]any{"a": "1", "b": "2"},
		"memory_mib": 8192,
		"machine":    "boat-dev/app",
	}

	h1, err := computePlanHash("machine create", "boat-dev/app", p1)
	if err != nil {
		t.Fatalf("computePlanHash p1: %v", err)
	}
	h2, err := computePlanHash("machine create", "boat-dev/app", p2)
	if err != nil {
		t.Fatalf("computePlanHash p2: %v", err)
	}
	if !strings.HasPrefix(h1, "sha256:") || len(h1) != len("sha256:")+64 {
		t.Fatalf("unexpected plan hash format: %q", h1)
	}
	if h1 != h2 {
		t.Fatalf("plan hashes differed for equivalent maps: %s != %s", h1, h2)
	}

	// Nil and empty params produce identical hashes.
	hNil, err := computePlanHash("machine destroy", "int-1", nil)
	if err != nil {
		t.Fatalf("computePlanHash nil: %v", err)
	}
	hEmpty, err := computePlanHash("machine destroy", "int-1", map[string]any{})
	if err != nil {
		t.Fatalf("computePlanHash empty: %v", err)
	}
	if hNil != hEmpty {
		t.Fatalf("nil vs empty params hash mismatch: %s != %s", hNil, hEmpty)
	}

	// Changing verb, target, or params changes the hash.
	hDiffVerb, _ := computePlanHash("machine destroy", "boat-dev/app", p1)
	hDiffTarget, _ := computePlanHash("machine create", "boat-dev/other", p1)
	hDiffParam, _ := computePlanHash("machine create", "boat-dev/app", map[string]any{
		"machine":    "boat-dev/app",
		"memory_mib": 16384,
		"metadata":   map[string]any{"a": "1", "b": "2"},
	})
	if h1 == hDiffVerb || h1 == hDiffTarget || h1 == hDiffParam {
		t.Fatalf("plan hash failed to distinguish mutations: base=%s verb=%s target=%s param=%s", h1, hDiffVerb, hDiffTarget, hDiffParam)
	}

	// verifyPlanHash returns non-retryable SW_PLAN_DRIFT on mismatch.
	plan, err := buildMutationPlan("machine create", capability.MachineCreateV1, "boat-dev/app", p1, "sw machine create app --instance boat-dev", nil)
	if err != nil {
		t.Fatalf("buildMutationPlan: %v", err)
	}
	if err := verifyPlanHash(plan, plan.PlanHash, "sw machine create app --plan"); err != nil {
		t.Fatalf("expected matching hash to verify, got %v", err)
	}
	if err := verifyPlanHash(plan, strings.ToUpper(plan.PlanHash), "sw machine create app --plan"); err != nil {
		t.Fatalf("expected case-insensitive hash match to verify, got %v", err)
	}
	driftErr := verifyPlanHash(plan, "sha256:0000000000000000000000000000000000000000000000000000000000000000", "sw machine create app --plan")
	if errorCode(driftErr) != "SW_PLAN_DRIFT" {
		t.Fatalf("expected SW_PLAN_DRIFT, got %v", driftErr)
	}
	env := structuredError(driftErr)
	if env.Retryable {
		t.Fatalf("expected SW_PLAN_DRIFT retryable=false, got true")
	}
	if env.ContractVersion != contract.ContractVersionV9 {
		t.Fatalf("contract_version = %d, want %d", env.ContractVersion, contract.ContractVersionV9)
	}
	if env.Error.Reason == nil || *env.Error.Reason != "SW_PLAN_DRIFT" {
		t.Fatalf("unexpected error reason: %+v", env.Error)
	}
}

func TestPlanMachineDestroyPlanAndApply(t *testing.T) {
	t.Parallel()

	guestHome := t.TempDir()
	repoDir := filepath.Join(guestHome, "workspace", "app")
	initGitRepoWithRemote(t, repoDir)

	f := startExecFakeDaemon(t)
	f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

	// 1. Mutual exclusion rejects --plan + --apply-plan before any mutation.
	for _, args := range [][]string{
		{"machine", "destroy", "int-9054", "--plan", "--apply-plan", "sha256:deadbeef"},
		{"machine", "destroy", "int-9054", "--plan", "--apply-plan", "sha256:deadbeef", "-o", "json"},
		{"machine", "destroy", "int-9054", "--apply-plan", "   "},
	} {
		stdout, _, err := f.run("", args...)
		if errorCode(err) != "SW_USAGE" {
			t.Fatalf("%v: expected SW_USAGE, got err=%v stdout=%q", args, err, stdout)
		}
		if len(args) > 0 && args[len(args)-1] == "json" {
			var env structuredErrorResponse
			if uErr := json.Unmarshal([]byte(stdout), &env); uErr != nil {
				t.Fatalf("%v: expected JSON error envelope, got %q (%v)", args, stdout, uErr)
			}
			if env.Error.Reason == nil || *env.Error.Reason != "SW_USAGE" || env.Retryable {
				t.Fatalf("%v: unexpected JSON error envelope: %+v", args, env)
			}
		}
	}
	if f.deleteCalls != 0 {
		t.Fatalf("expected 0 delete calls after invalid plan flags, got %d", f.deleteCalls)
	}

	// 2. --plan -o json produces deterministic hash + apply_command and zero mutations.
	jsonOut1, _, err := f.run("", "machine", "destroy", "int-9054", "--plan", "-o", "json")
	if err != nil {
		t.Fatalf("machine destroy --plan -o json failed: %v", err)
	}
	var plan1 mutationPlan
	if err := json.Unmarshal([]byte(jsonOut1), &plan1); err != nil {
		t.Fatalf("unmarshal plan1: %v\n%s", err, jsonOut1)
	}
	if plan1.ContractVersion != contract.ContractVersionV9 || plan1.Mode != "plan" || plan1.Verb != "machine destroy" {
		t.Fatalf("unexpected plan1 metadata: %+v", plan1)
	}
	if !strings.HasPrefix(plan1.PlanHash, "sha256:") {
		t.Fatalf("expected sha256: plan hash, got %q", plan1.PlanHash)
	}
	wantApply := "sw machine destroy int-9054 --apply-plan " + plan1.PlanHash
	if plan1.ApplyCommand != wantApply {
		t.Fatalf("apply_command = %q, want %q", plan1.ApplyCommand, wantApply)
	}

	jsonOut2, _, err := f.run("", "machine", "destroy", "int-9054", "--plan", "-o", "json")
	if err != nil {
		t.Fatalf("second machine destroy --plan -o json failed: %v", err)
	}
	var plan2 mutationPlan
	if err := json.Unmarshal([]byte(jsonOut2), &plan2); err != nil {
		t.Fatalf("unmarshal plan2: %v", err)
	}
	if plan1.PlanHash != plan2.PlanHash {
		t.Fatalf("plan hash not deterministic: %s != %s", plan1.PlanHash, plan2.PlanHash)
	}

	// 3. --plan text mode renders readable summary with apply command and zero mutations.
	textOut, _, err := f.run("", "machine", "destroy", "int-9054", "--plan")
	if err != nil {
		t.Fatalf("machine destroy --plan text failed: %v", err)
	}
	for _, want := range []string{"Plan:", "machine destroy", "Plan hash:", plan1.PlanHash, "Apply:", wantApply} {
		if !strings.Contains(textOut, want) {
			t.Fatalf("text plan output missing %q:\n%s", want, textOut)
		}
	}
	if f.deleteCalls != 0 {
		t.Fatalf("expected 0 delete calls after --plan, got %d", f.deleteCalls)
	}

	// 4. --apply-plan with wrong hash fails with SW_PLAN_DRIFT (text + JSON) and zero mutations.
	wrongHash := "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	_, _, err = f.run("", "machine", "destroy", "int-9054", "--apply-plan", wrongHash)
	if errorCode(err) != "SW_PLAN_DRIFT" || !strings.Contains(err.Error(), "--plan") {
		t.Fatalf("expected SW_PLAN_DRIFT with --plan hint in text mode, got %v", err)
	}

	driftJSON, _, err := f.run("", "machine", "destroy", "int-9054", "--apply-plan", wrongHash, "-o", "json")
	if errorCode(err) != "SW_PLAN_DRIFT" {
		t.Fatalf("expected SW_PLAN_DRIFT in JSON mode, got %v", err)
	}
	var driftEnv structuredErrorResponse
	if err := json.Unmarshal([]byte(driftJSON), &driftEnv); err != nil {
		t.Fatalf("expected JSON error envelope on drift, got %q (%v)", driftJSON, err)
	}
	if driftEnv.ContractVersion != contract.ContractVersionV9 || driftEnv.Retryable {
		t.Fatalf("unexpected drift envelope header: %+v", driftEnv)
	}
	if driftEnv.Error.Reason == nil || *driftEnv.Error.Reason != "SW_PLAN_DRIFT" {
		t.Fatalf("unexpected drift error reason: %+v", driftEnv.Error)
	}
	if driftEnv.Error.Hint == nil || !strings.Contains(*driftEnv.Error.Hint, "--plan") {
		t.Fatalf("expected drift hint mentioning --plan, got %+v", driftEnv.Error)
	}
	if f.deleteCalls != 0 {
		t.Fatalf("expected 0 delete calls on drift, got %d", f.deleteCalls)
	}

	// 5. Drift when workspace state changes between --plan and --apply-plan (repo becomes dirty).
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("dirty edit after plan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err = f.run("", "machine", "destroy", "int-9054", "--apply-plan", plan1.PlanHash, "-o", "json")
	if errorCode(err) != "SW_PLAN_DRIFT" {
		t.Fatalf("expected SW_PLAN_DRIFT after workspace became dirty, got %v", err)
	}
	if f.deleteCalls != 0 {
		t.Fatalf("expected 0 delete calls after state drift, got %d", f.deleteCalls)
	}

	// Restore clean repo so plan1 matches again, then apply succeeds.
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	applyOut, _, err := f.run("", "machine", "destroy", "int-9054", "--apply-plan", plan1.PlanHash, "-o", "json")
	if err != nil {
		t.Fatalf("machine destroy --apply-plan with matching hash failed: %v\nstdout=%s", err, applyOut)
	}
	if f.deleteCalls != 1 {
		t.Fatalf("expected 1 delete call after matching --apply-plan, got %d", f.deleteCalls)
	}
	var destroyRes cliDestroyResult
	if err := json.Unmarshal([]byte(applyOut), &destroyRes); err != nil || !destroyRes.Deleted {
		t.Fatalf("expected deleted=true in JSON output, got %q (%v)", applyOut, err)
	}
}

func TestPlanMachineCreatePlanAndApply(t *testing.T) {
	t.Parallel()

	f := newFakeForged(t)
	f.lifecycle = cliLifecycleResult{Machine: "boat-dev/int-2026", Branch: "INT-2026", Action: "created", Provisioned: true}

	// 1. Mutual exclusion fails with SW_USAGE and zero daemon submissions.
	stdout, _, err := f.run(t, "machine", "create", "int-2026", "--plan", "--apply-plan", "sha256:abc", "-o", "json")
	if errorCode(err) != "SW_USAGE" {
		t.Fatalf("expected SW_USAGE, got %v", err)
	}
	var usageEnv structuredErrorResponse
	if err := json.Unmarshal([]byte(stdout), &usageEnv); err != nil || usageEnv.Error.Reason == nil || *usageEnv.Error.Reason != "SW_USAGE" {
		t.Fatalf("expected SW_USAGE JSON envelope, got %q (%v)", stdout, err)
	}
	if f.sends != 0 {
		t.Fatalf("expected 0 daemon submissions on mutual exclusion, got %d", f.sends)
	}

	// 2. --plan -o json is deterministic regardless of --metadata flag order and performs 0 daemon calls.
	out1, _, err := f.run(t, "machine", "create", "int-2026", "--instance", "boat-dev", "--branch", "INT-2026", "--memory-mib", "8192", "--metadata", "b=2", "--metadata", "a=1", "--plan", "-o", "json")
	if err != nil {
		t.Fatalf("machine create --plan failed: %v", err)
	}
	out2, _, err := f.run(t, "machine", "create", "int-2026", "--instance", "boat-dev", "--branch", "INT-2026", "--memory-mib", "8192", "--metadata", "a=1", "--metadata", "b=2", "--plan", "-o", "json")
	if err != nil {
		t.Fatalf("second machine create --plan failed: %v", err)
	}
	var plan1, plan2 mutationPlan
	if err := json.Unmarshal([]byte(out1), &plan1); err != nil {
		t.Fatalf("unmarshal plan1: %v\n%s", err, out1)
	}
	if err := json.Unmarshal([]byte(out2), &plan2); err != nil {
		t.Fatalf("unmarshal plan2: %v\n%s", err, out2)
	}
	if plan1.PlanHash != plan2.PlanHash {
		t.Fatalf("metadata flag ordering changed plan hash: %s != %s", plan1.PlanHash, plan2.PlanHash)
	}
	if plan1.ResolvedTarget != "boat-dev/int-2026" || plan1.Capability != capability.MachineCreateV1 {
		t.Fatalf("unexpected create plan: %+v", plan1)
	}
	if !strings.Contains(plan1.ApplyCommand, "--apply-plan "+plan1.PlanHash) {
		t.Fatalf("apply_command missing plan hash: %q", plan1.ApplyCommand)
	}

	// Text mode prints readable summary and apply hint.
	textOut, _, err := f.run(t, "machine", "create", "int-2026", "--instance", "boat-dev", "--branch", "INT-2026", "--memory-mib", "8192", "--metadata", "a=1", "--metadata", "b=2", "--plan")
	if err != nil {
		t.Fatalf("machine create --plan text failed: %v", err)
	}
	if !strings.Contains(textOut, plan1.PlanHash) || !strings.Contains(textOut, "Apply:") {
		t.Fatalf("unexpected text plan output:\n%s", textOut)
	}
	if f.sends != 0 {
		t.Fatalf("expected 0 daemon submissions after --plan, got %d", f.sends)
	}

	// 3. Drifted param with old hash fails with SW_PLAN_DRIFT (text + JSON) and 0 daemon submissions.
	_, _, err = f.run(t, "machine", "create", "int-2026", "--instance", "boat-dev", "--branch", "INT-2026", "--memory-mib", "16384", "--metadata", "a=1", "--metadata", "b=2", "--apply-plan", plan1.PlanHash)
	if errorCode(err) != "SW_PLAN_DRIFT" {
		t.Fatalf("expected SW_PLAN_DRIFT in text mode, got %v", err)
	}
	driftJSON, _, err := f.run(t, "machine", "create", "int-2026", "--instance", "boat-dev", "--branch", "INT-2026", "--memory-mib", "16384", "--metadata", "a=1", "--metadata", "b=2", "--apply-plan", plan1.PlanHash, "-o", "json")
	if errorCode(err) != "SW_PLAN_DRIFT" {
		t.Fatalf("expected SW_PLAN_DRIFT in JSON mode, got %v", err)
	}
	var driftEnv structuredErrorResponse
	if err := json.Unmarshal([]byte(driftJSON), &driftEnv); err != nil {
		t.Fatalf("invalid drift JSON: %v\n%s", err, driftJSON)
	}
	if driftEnv.Retryable || driftEnv.Error.Reason == nil || *driftEnv.Error.Reason != "SW_PLAN_DRIFT" {
		t.Fatalf("unexpected drift envelope: %+v", driftEnv)
	}
	if f.sends != 0 {
		t.Fatalf("expected 0 daemon submissions after SW_PLAN_DRIFT, got %d", f.sends)
	}

	// 4. Matching --apply-plan proceeds and submits machine.create.v1.
	_, _, err = f.run(t, "machine", "create", "int-2026", "--instance", "boat-dev", "--branch", "INT-2026", "--memory-mib", "8192", "--metadata", "a=1", "--metadata", "b=2", "--apply-plan", plan1.PlanHash)
	if err != nil {
		t.Fatalf("machine create --apply-plan failed: %v", err)
	}
	if f.sends != 1 {
		t.Fatalf("expected 1 daemon submission on matching --apply-plan, got %d", f.sends)
	}
	capName, _ := f.lastSent(t)
	if capName != capability.MachineCreateV1 {
		t.Fatalf("submitted capability = %q, want %q", capName, capability.MachineCreateV1)
	}
}

func TestPlanIngressSharePlanAndApply(t *testing.T) {
	t.Parallel()

	f := startTwelveVerbFakeDaemon(t)
	registerIngressShareCapabilities(t, f)

	forkedShare := map[string]any{
		"key":                "workstation/shr_300_1",
		"share_id":           "shr_300_1",
		"authority":          "workstation",
		"machine":            "int-9709-share",
		"machine_generation": "gen-3",
		"service":            "frontend",
		"port":               30000,
		"provider":           "dns01-wildcard",
		"scope":              "public",
		"url":                "https://int-9709-share.dev.example.com:8443/",
		"https_port":         8443,
		"created_at":         "2026-12-02T00:00:00Z",
		"expires_at":         "2026-12-02T00:30:00Z",
		"block_dev_paths":    true,
		"stale":              false,
	}
	f.opResult = map[string]any{
		"source_machine":       "int-9709",
		"copy":                 "int-9709-share",
		"revoked_destinations": []string{"aws", "gitlab"},
		"share":                forkedShare,
		"rows":                 []map[string]any{forkedShare},
	}

	// 1. Mutual exclusion fails with SW_USAGE and zero submissions.
	if _, _, err := f.run(nil, "ingress", "share", "int-9709", "frontend", "--plan", "--apply-plan", "sha256:abc"); errorCode(err) != "SW_USAGE" {
		t.Fatalf("expected SW_USAGE on mutual exclusion, got %v", err)
	}
	if len(f.submitted) != 0 {
		t.Fatalf("expected 0 submissions on mutual exclusion, got %d", len(f.submitted))
	}

	// 2. --plan is deterministic regardless of --revoke-access order and performs 0 submissions.
	out1, _, err := f.run(nil, "ingress", "share", "int-9709", "frontend", "--scope", "public", "--provider", "dns01-wildcard", "--ttl", "30m", "--fork", "--revoke-access", "gitlab,aws", "--plan", "-o", "json")
	if err != nil {
		t.Fatalf("ingress share --plan failed: %v", err)
	}
	out2, _, err := f.run(nil, "ingress", "share", "int-9709", "frontend", "--scope", "public", "--provider", "dns01-wildcard", "--ttl", "30m", "--fork", "--revoke-access", "aws,gitlab", "--plan", "-o", "json")
	if err != nil {
		t.Fatalf("second ingress share --plan failed: %v", err)
	}
	var plan1, plan2 mutationPlan
	if err := json.Unmarshal([]byte(out1), &plan1); err != nil {
		t.Fatalf("unmarshal plan1: %v\n%s", err, out1)
	}
	if err := json.Unmarshal([]byte(out2), &plan2); err != nil {
		t.Fatalf("unmarshal plan2: %v\n%s", err, out2)
	}
	if plan1.PlanHash != plan2.PlanHash {
		t.Fatalf("revoke-access ordering changed plan hash: %s != %s", plan1.PlanHash, plan2.PlanHash)
	}
	if plan1.Capability != capability.IngressForkShareV1 || plan1.ResolvedTarget != "int-9709/frontend" {
		t.Fatalf("unexpected share plan: %+v", plan1)
	}
	if len(f.submitted) != 0 {
		t.Fatalf("expected 0 submissions after --plan, got %d", len(f.submitted))
	}

	// 3. Drifting --scope with old hash fails with SW_PLAN_DRIFT (JSON + text) and 0 submissions.
	driftJSON, _, err := f.run(nil, "ingress", "share", "int-9709", "frontend", "--scope", "tailnet", "--provider", "dns01-wildcard", "--ttl", "30m", "--fork", "--revoke-access", "aws,gitlab", "--apply-plan", plan1.PlanHash, "-o", "json")
	if errorCode(err) != "SW_PLAN_DRIFT" {
		t.Fatalf("expected SW_PLAN_DRIFT on scope drift, got %v", err)
	}
	var driftEnv structuredErrorResponse
	if err := json.Unmarshal([]byte(driftJSON), &driftEnv); err != nil {
		t.Fatalf("invalid drift JSON: %v\n%s", err, driftJSON)
	}
	if driftEnv.Retryable || driftEnv.Error.Reason == nil || *driftEnv.Error.Reason != "SW_PLAN_DRIFT" {
		t.Fatalf("unexpected drift envelope: %+v", driftEnv)
	}
	if len(f.submitted) != 0 {
		t.Fatalf("expected 0 submissions after drift, got %d", len(f.submitted))
	}

	// 4. Matching --apply-plan proceeds and submits ingress.fork-share.v1.
	if _, _, err := f.run(nil, "ingress", "share", "int-9709", "frontend", "--scope", "public", "--provider", "dns01-wildcard", "--ttl", "30m", "--fork", "--revoke-access", "aws,gitlab", "--apply-plan", plan1.PlanHash); err != nil {
		t.Fatalf("ingress share --apply-plan failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.IngressForkShareV1 {
		t.Fatalf("expected 1 ingress.fork-share.v1 submission, got %+v", f.submitted)
	}
}
