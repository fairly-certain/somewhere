package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestRunTrustGateHonestExitAndFailClosedArtifacts(t *testing.T) {
	t.Run("run workload with [requires] enforces trust gate before inplace and remote execution", func(t *testing.T) {
		dir := t.TempDir()
		tomlText := `
[workspace]
name = "trusted-app"
workdir = "/workspace/app"

[workspace.env]
APP_ENV = "test"

[services.db]
uses = "postgres:16"
port = 5432

[workloads.local_check]
run = "echo local-ok"
where = "inplace"

[workloads.remote_test]
run = "go test ./..."
where = "auto"
needs = ["db"]
timeout_seconds = 120

[workloads.remote_test.env]
SUITE = "unit"

[requires]
destinations = ["api.example.com"]
secrets = ["NPM_TOKEN"]
`
		if err := os.WriteFile(filepath.Join(dir, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
			t.Fatal(err)
		}

		// Denied trust gate blocks inplace execution before runner is ever called.
		fDenied := startTwelveVerbFakeDaemon(t)
		fDenied.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
			return contract.OperationStateFailed, map[string]any{"message": "project trust refused"}
		}
		rec := &recordingRunner{}
		if _, _, err := fDenied.run(rec, "run", "--dir", dir, "local_check"); err == nil {
			t.Fatal("expected inplace workload with denied [requires] to fail closed")
		}
		if len(rec.calls) != 0 {
			t.Fatalf("inplace runner must NEVER execute when trust is denied: %+v", rec.calls)
		}
		if len(fDenied.submitted) != 1 || fDenied.submitted[0].Capability != capability.PlanApplyV1 {
			t.Fatalf("expected trust gate plan.apply.v1, got %+v", fDenied.submitted)
		}

		// Approved trust + needs services submits plan.apply.v1 (NOT raw machine.service.ensure.v1) then offload.run.v1 with bound machine + merged env/cwd/timeout.
		fOK := startTwelveVerbFakeDaemon(t)
		boundSlug := inferProjectWorkspaceTarget(dir)
		boundQualified := "boat/" + boundSlug
		fOK.views["machines"] = []map[string]any{
			{"source": "boat", "current": map[string]any{
				"host": "local", "machine": boundQualified, "provider_instance": "boat", "observed": "running",
				"fleet": map[string]any{"name": boundSlug, "provider": "boat", "state": "running"},
			}},
		}
		fOK.opResult = map[string]any{"decision": "remote", "instance": "boat", "exit_status": 0}
		if _, _, err := fOK.run(rec, "run", "--dir", dir, "remote_test"); err != nil {
			t.Fatalf("remote_test with approved trust failed: %v", err)
		}
		if len(fOK.submitted) != 2 {
			t.Fatalf("expected 2 intents (plan.apply.v1 + offload.run.v1), got %+v", fOK.submitted)
		}
		if fOK.submitted[0].Capability != capability.PlanApplyV1 {
			t.Fatalf("needs services must route through plan.apply.v1, got %s", fOK.submitted[0].Capability)
		}
		if _, hasTrust := fOK.submitted[0].Arguments["trust"]; !hasTrust {
			t.Fatalf("plan.apply.v1 must carry trust block: %+v", fOK.submitted[0].Arguments)
		}
		offloadArgs := fOK.submitted[1].Arguments
		if offloadArgs["machine"] != boundQualified || offloadArgs["cwd"] != "/workspace/app" || offloadArgs["timeout_seconds"] != float64(120) {
			t.Fatalf("expected bound machine, cwd, and timeout_seconds forwarded on offload.run.v1: %+v", offloadArgs)
		}
		envMap, _ := offloadArgs["env"].(map[string]any)
		if envMap["APP_ENV"] != "test" || envMap["SUITE"] != "unit" {
			t.Fatalf("expected merged env forwarded on offload.run.v1: %+v", offloadArgs)
		}
	})

	t.Run("offload decision local executes locally, ask_approval fails, and remote non-zero exit propagates", func(t *testing.T) {
		dir := t.TempDir()
		tomlText := "[workloads.check]\nrun = \"echo ran\"\nwhere = \"auto\"\n"
		if err := os.WriteFile(filepath.Join(dir, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
			t.Fatal(err)
		}

		// 1. decision == "local" executes locally and propagates exit code 5.
		fLocal := startTwelveVerbFakeDaemon(t)
		fLocal.opResult = map[string]any{"decision": "local"}
		recFail := &recordingRunner{exitCode: 5}
		_, _, err := fLocal.run(recFail, "run", "--dir", dir, "check")
		if err == nil || clierror.ExitCode(err) != 5 {
			t.Fatalf("decision=local must run locally and propagate exit code 5, got err=%v code=%d", err, clierror.ExitCode(err))
		}
		if len(recFail.calls) != 1 || recFail.calls[0].Name != "echo" {
			t.Fatalf("expected local runner invoked once, got %+v", recFail.calls)
		}

		// 2. decision == "ask_approval" fails non-zero (daemon fails offload.run.v1 with SW_PLACEMENT_ALLOWANCE).
		fAsk := startTwelveVerbFakeDaemon(t)
		fAsk.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
			return contract.OperationStateFailed, map[string]any{
				"error": map[string]any{
					"code":    "failed",
					"reason":  "SW_PLACEMENT_ALLOWANCE",
					"message": "offload requires explicit PAYG approval before running",
				},
			}
		}
		_, _, err = fAsk.run(&recordingRunner{}, "run", "--dir", dir, "check")
		if err == nil || !strings.Contains(err.Error(), "SW_PLACEMENT_ALLOWANCE") {
			t.Fatalf("expected SW_PLACEMENT_ALLOWANCE, got %v", err)
		}

		// 3. Remote exit_status != 0 propagates exact exit code (both succeeded result and failed operation message).
		fExit := startTwelveVerbFakeDaemon(t)
		fExit.opResult = map[string]any{"decision": "remote", "instance": "boat", "exit_status": 42}
		_, _, err = fExit.run(&recordingRunner{}, "run", "--dir", dir, "check")
		if err == nil || clierror.ExitCode(err) != 42 {
			t.Fatalf("expected remote exit code 42 propagated, got err=%v code=%d", err, clierror.ExitCode(err))
		}

		fFailedExit := startTwelveVerbFakeDaemon(t)
		fFailedExit.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
			return contract.OperationStateFailed, map[string]any{"message": "offload command exited with status 42 (teardown completed and placement reservation released)"}
		}
		_, _, err = fFailedExit.run(&recordingRunner{}, "run", "--dir", dir, "check")
		if err == nil || clierror.ExitCode(err) != 42 {
			t.Fatalf("failed offload with 'exited with status 42' must preserve exit code 42, got err=%v code=%d", err, clierror.ExitCode(err))
		}

		// 4. --manifest cannot bypass enclosing somewhere.toml [requires] trust gate.
		dirBypass := t.TempDir()
		if err := os.WriteFile(filepath.Join(dirBypass, "somewhere.toml"), []byte("[requires]\ndestinations = [\"api.example.com\"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		wfDir := filepath.Join(dirBypass, ".somewhere")
		if err := os.MkdirAll(wfDir, 0o700); err != nil {
			t.Fatal(err)
		}
		wfPath := filepath.Join(wfDir, "workloads.yaml")
		if err := os.WriteFile(wfPath, []byte("version: 1\nworkloads:\n  smoke:\n    command: echo hi\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		fBypass := startTwelveVerbFakeDaemon(t)
		fBypass.returnTerminalOnSubmit = true
		fBypass.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
			return contract.OperationStateFailed, map[string]any{"message": "trust denied"}
		}
		if _, _, err := fBypass.run(&recordingRunner{}, "run", "--dir", dirBypass, "--manifest", wfPath, "smoke"); err == nil {
			t.Fatal("--manifest must NOT bypass enclosing somewhere.toml [requires] trust gate")
		}
		if len(fBypass.submitted) != 1 || fBypass.submitted[0].Capability != capability.PlanApplyV1 {
			t.Fatalf("expected enclosing trust gate plan.apply.v1 before offload.run.v1, got %+v", fBypass.submitted)
		}
	})

	t.Run("verifyRunArtifacts fails closed on missing, omitted daemon record, undeclared with empty declared, empty digest, or mismatch", func(t *testing.T) {
		dir := t.TempDir()
		content := []byte("artifact-payload")
		sum := sha256.Sum256(content)
		goodHex := hex.EncodeToString(sum[:])

		// Real kernel wire format: top-level `artifacts` carries EvidenceRefs ({ref, bytes}),
		// while workload artifact digests arrive in `output_artifacts` or `_output.artifacts`.
		kernelEvidence := []any{map[string]any{"ref": "art_01", "content": "text/plain", "bytes": 42}}

		// Missing file -> error.
		resGoodMeta := map[string]any{
			"artifacts":        kernelEvidence,
			"output_artifacts": []any{map[string]any{"path": "dist/out.txt", "sha256": "sha256:" + goodHex}},
		}
		if got, err := verifyRunArtifacts(contract.Operation{Result: &resGoodMeta}, []string{"dist/out.txt"}, dir, false); err == nil || len(got) != 0 {
			t.Fatalf("missing artifact must fail closed: got=%v err=%v", got, err)
		}

		// Write real file.
		if err := os.MkdirAll(filepath.Join(dir, "dist"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "dist", "out.txt"), content, 0o600); err != nil {
			t.Fatal(err)
		}

		// Remote run with kernel EvidenceRefs AND valid output_artifacts digest -> passes.
		got, err := verifyRunArtifacts(contract.Operation{Result: &resGoodMeta}, []string{"dist/out.txt"}, dir, false)
		if err != nil || len(got) != 1 || got[0] != "dist/out.txt" {
			t.Fatalf("valid output_artifacts failed: got=%v err=%v", got, err)
		}

		// Relocated kernel `_output.artifacts` also verifies cleanly while ignoring top-level EvidenceRefs.
		resRelocated := map[string]any{
			"artifacts": kernelEvidence,
			"_output":   map[string]any{"artifacts": []any{map[string]any{"path": "dist/out.txt", "sha256": goodHex}}},
		}
		gotReloc, err := verifyRunArtifacts(contract.Operation{Result: &resRelocated}, []string{"dist/out.txt"}, dir, false)
		if err != nil || len(gotReloc) != 1 || gotReloc[0] != "dist/out.txt" {
			t.Fatalf("relocated _output.artifacts failed: got=%v err=%v", gotReloc, err)
		}

		// Top-level kernel EvidenceRefs alone with empty declared list -> succeeds (NEVER misparsed as workload artifacts).
		resEvidenceOnly := map[string]any{"decision": "remote", "artifacts": kernelEvidence}
		if gotEmpty, err := verifyRunArtifacts(contract.Operation{Result: &resEvidenceOnly}, nil, dir, false); err != nil || len(gotEmpty) != 0 {
			t.Fatalf("kernel EvidenceRefs alone with no declared artifacts must succeed, got=%v err=%v", gotEmpty, err)
		}

		// Remote run where daemon OMITTED output_artifacts record completely -> MUST fail closed!
		if _, err := verifyRunArtifacts(contract.Operation{Result: &resEvidenceOnly}, []string{"dist/out.txt"}, dir, false); err == nil {
			t.Fatal("omitted daemon output_artifacts record on remote run must fail closed")
		}

		// Empty declared list yet daemon reports unexpected output_artifacts -> MUST fail closed!
		if _, err := verifyRunArtifacts(contract.Operation{Result: &resGoodMeta}, nil, dir, false); err == nil {
			t.Fatal("undeclared daemon output_artifacts when declared is empty must fail closed")
		}

		// Local inplace run without daemon report -> hashes local file and passes.
		gotLocal, err := verifyRunArtifacts(contract.Operation{}, []string{"dist/out.txt"}, dir, true)
		if err != nil || len(gotLocal) != 1 || gotLocal[0] != "dist/out.txt" {
			t.Fatalf("local inplace artifact failed: got=%v err=%v", gotLocal, err)
		}

		// Empty digest -> fails closed.
		resEmpty := map[string]any{"output_artifacts": []any{map[string]any{"path": "dist/out.txt", "sha256": ""}}}
		if _, err := verifyRunArtifacts(contract.Operation{Result: &resEmpty}, []string{"dist/out.txt"}, dir, false); err == nil {
			t.Fatal("empty sha256 must fail closed")
		}

		// Mismatched digest -> fails closed.
		resBad := map[string]any{"output_artifacts": []any{map[string]any{"path": "dist/out.txt", "sha256": strings.Repeat("0", 64)}}}
		if _, err := verifyRunArtifacts(contract.Operation{Result: &resBad}, []string{"dist/out.txt"}, dir, false); err == nil {
			t.Fatal("mismatched sha256 must fail closed")
		}

		// Undeclared path -> fails closed.
		resUndecl := map[string]any{"output_artifacts": []any{map[string]any{"path": "secret.txt", "sha256": goodHex}}}
		if _, err := verifyRunArtifacts(contract.Operation{Result: &resUndecl}, []string{"dist/out.txt"}, dir, false); err == nil {
			t.Fatal("undeclared artifact must fail closed")
		}
	})
}

func TestUnifiedContextResolutionAndProjectIdentity(t *testing.T) {
	t.Setenv("SOMEWHERE_CONTEXT", "")
	t.Setenv("SOMEWHERE_CONTEXT", "")

	base := t.TempDir()
	workDir := filepath.Join(base, "work")
	deepDir := filepath.Join(workDir, "team-a", "repo")
	otherDir := filepath.Join(base, "personal", "repo")
	for _, d := range []string{deepDir, otherDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	cfgPath := filepath.Join(base, "forge.yaml")
	cfgYAML := "default_context: fallback\ncontexts:\n" +
		"  fallback:\n    vpn:\n      mode: none\n" +
		"  work:\n    directories:\n      - " + workDir + "\n" +
		"  team-a:\n    directories:\n      - " + filepath.Join(workDir, "team-a") + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := &globalOptions{configPath: cfgPath}

	// Longest-prefix match selects team-a over work.
	if got := resolveActiveContext("", deepDir, opts); got != "team-a" {
		t.Fatalf("longest-prefix dir match = %q, want team-a", got)
	}
	// Non-matching directory falls back to default_context.
	if got := resolveActiveContext("", otherDir, opts); got != "fallback" {
		t.Fatalf("default_context fallback = %q, want fallback", got)
	}
	// SOMEWHERE_CONTEXT overrides directory & default_context; SOMEWHERE_CONTEXT overrides SOMEWHERE_CONTEXT; explicit flag overrides all.
	t.Setenv("SOMEWHERE_CONTEXT", "work")
	if got := resolveActiveContext("", deepDir, opts); got != "work" {
		t.Fatalf("SOMEWHERE_CONTEXT = %q, want work", got)
	}
	t.Setenv("SOMEWHERE_CONTEXT", "fallback")
	if got := resolveActiveContext("", deepDir, opts); got != "fallback" {
		t.Fatalf("SOMEWHERE_CONTEXT = %q, want fallback", got)
	}
	if got := resolveActiveContext("team-a", deepDir, opts); got != "team-a" {
		t.Fatalf("explicit --context flag = %q, want team-a", got)
	}

	// Verify daemon.open sends directory-mapped Context header for down/status/up uniformly.
	t.Setenv("SOMEWHERE_CONTEXT", "")
	t.Setenv("SOMEWHERE_CONTEXT", "")
	f := startTwelveVerbFakeDaemon(t)
	if _, _, err := f.run(nil, "--config", cfgPath, "status"); err != nil {
		t.Fatalf("status with --config failed: %v", err)
	}
	f.mu.Lock()
	ctxHeaders := append([]string(nil), f.allCtxHeaders...)
	f.mu.Unlock()
	foundFallback := false
	for _, h := range ctxHeaders {
		if h == "fallback" {
			foundFallback = true
		}
	}
	if !foundFallback {
		t.Fatalf("expected daemon.open to send X-Sw-Context: fallback from default_context, got %v", ctxHeaders)
	}

	// Subdirectory-mapped Context below manifest.Root: HTTP header Context MUST equal PlanTrust.Context!
	subRepo := filepath.Join(workDir, "mono")
	subMapped := filepath.Join(subRepo, "sub-team")
	if err := os.MkdirAll(subMapped, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subRepo, "somewhere.toml"), []byte("[workspace]\nname = \"mono\"\n[requires]\ndestinations = [\"api.example.com\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	subCfgPath := filepath.Join(base, "sub-forge.yaml")
	subCfgYAML := "contexts:\n  sub-ctx:\n    directories:\n      - " + subMapped + "\n"
	if err := os.WriteFile(subCfgPath, []byte(subCfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	fSub := startTwelveVerbFakeDaemon(t)
	fSub.views["providers"] = []map[string]any{
		{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok", "primary": true, "economics": map[string]any{"billing_model": "local_free"}}},
	}
	if _, _, err := fSub.run(nil, "--config", subCfgPath, "up", "--dir", subMapped); err != nil {
		t.Fatalf("up in subdirectory-mapped Context failed: %v", err)
	}
	trustMap, _ := fSub.submitted[0].Arguments["trust"].(map[string]any)
	if trustMap["context"] != "sub-ctx" {
		t.Fatalf("PlanTrust.Context = %v, want sub-ctx (matching HTTP X-Sw-Context)", trustMap["context"])
	}
	fSub.mu.Lock()
	subHeaders := append([]string(nil), fSub.allCtxHeaders...)
	fSub.mu.Unlock()
	if len(subHeaders) == 0 || subHeaders[len(subHeaders)-1] != "sub-ctx" {
		t.Fatalf("expected X-Sw-Context: sub-ctx matching PlanTrust.Context, got %v", subHeaders)
	}

	// Collision resistance: same [workspace].name in two directories produces distinct machine names.
	m := &config.ProjectManifest{Workspace: config.ProjectWorkspace{Name: "app"}}
	nameA := resolveProjectMachineName(deepDir, m)
	nameB := resolveProjectMachineName(otherDir, m)
	if nameA == nameB || !strings.HasPrefix(nameA, "app-") || !strings.HasPrefix(nameB, "app-") {
		t.Fatalf("expected distinct canonical-root-suffixed machine names, got %q and %q", nameA, nameB)
	}
}

func TestDevUpSchemaAndEnvStateRoundTrip(t *testing.T) {
	t.Run("saveDevState writes Makefile-compatible sw-remote-dev.env and loadDevState reads .env", func(t *testing.T) {
		gitDir := t.TempDir()
		envPath := devStatePath(gitDir)
		if filepath.Base(envPath) != "sw-remote-dev.env" {
			t.Fatalf("devStatePath = %q, want basename sw-remote-dev.env", envPath)
		}
		want := devState{
			Target:       "boat-dev/rdev-demo",
			RepoDir:      "/workspace/somewhere",
			BaseSHA:      "0123456789abcdef0123456789abcdef01234567",
			WorktreePath: "/tmp/wt-demo",
		}
		if err := saveDevState(envPath, want); err != nil {
			t.Fatalf("saveDevState: %v", err)
		}
		raw, err := os.ReadFile(envPath)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, wantLine := range []string{
			"REMOTE_DEV_TARGET='boat-dev/rdev-demo'",
			"REMOTE_DEV_REPO_DIR='/workspace/somewhere'",
			"REMOTE_DEV_BASE_SHA='0123456789abcdef0123456789abcdef01234567'",
			"WORKTREE_PATH='/tmp/wt-demo'",
		} {
			if !strings.Contains(text, wantLine) {
				t.Fatalf("sw-remote-dev.env missing %q:\n%s", wantLine, text)
			}
		}
		got, bound, err := loadDevState(envPath)
		if err != nil || !bound || got != want {
			t.Fatalf("loadDevState(.env) = %+v bound=%v err=%v, want %+v", got, bound, err, want)
		}
	})

	t.Run("dev up submits machine and instance fields matching machine.create.v1 schema", func(t *testing.T) {
		repoDir, _ := initDevTestRepo(t)
		t.Chdir(repoDir)
		f := startTwelveVerbFakeDaemon(t)
		_, _, err := f.run(&devHybridRunner{}, "dev", "up", "--provider", "boat-dev", "--name", "box-1")
		if err != nil {
			t.Fatalf("dev up failed: %v", err)
		}
		if len(f.submitted) == 0 || f.submitted[0].Capability != capability.MachineCreateV1 {
			t.Fatalf("expected machine.create.v1 first, got %+v", f.submitted)
		}
		args := f.submitted[0].Arguments
		if args["machine"] != "boat-dev/box-1" || args["instance"] != "boat-dev" {
			t.Fatalf("machine.create.v1 must send machine & instance, got %+v", args)
		}
		if _, hasOldName := args["name"]; hasOldName {
			t.Fatalf("machine.create.v1 must not send legacy 'name' key: %+v", args)
		}
		if _, hasOldProv := args["provider"]; hasOldProv {
			t.Fatalf("machine.create.v1 must not send legacy 'provider' key: %+v", args)
		}
	})
}
