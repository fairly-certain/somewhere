package cli

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
)

func TestW2R4RecursiveSchemaRatchet(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)

	// Send plan.apply.v1 with steps: [{}] directly over the Unix socket to prove
	// the recursive validator rejects missing nested PlanStep required fields with HTTP 400.
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", f.socket)
			},
		},
		Timeout: 5 * time.Second,
	}

	payload := `{"key":"cli-test-nested-01","capability":"plan.apply.v1","arguments":{"version":"sw.plan.v1","plan_id":"project:bad","steps":[{}]}}`
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://forged/v1/intents", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("plan.apply.v1 with steps:[{}] returned HTTP %d, want 400", resp.StatusCode)
	}
	var errBody map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&errBody); err != nil {
		t.Fatal(err)
	}
	errObj, _ := errBody["error"].(map[string]any)
	if errObj["reason"] != "SW_SCHEMA_VALIDATION_FAILED" {
		t.Fatalf("expected SW_SCHEMA_VALIDATION_FAILED, got %+v", errBody)
	}

	// Verify $ref, anyOf, oneOf, allOf, and enum/type validation directly.
	refSchema := map[string]any{
		"type": "object",
		"$defs": map[string]any{
			"item": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []any{"name"},
				"properties": map[string]any{
					"name": map[string]any{"type": "string"},
					"mode": map[string]any{"enum": []any{"fast", "safe"}},
				},
			},
		},
		"properties": map[string]any{
			"items": map[string]any{
				"type":  "array",
				"items": map[string]any{"$ref": "#/$defs/item"},
			},
		},
	}
	if err := validateArgsAgainstStrictSchema("test.v1", map[string]any{
		"items": []any{map[string]any{"name": "ok", "mode": "fast"}},
	}, refSchema); err != nil {
		t.Fatalf("valid $ref array failed: %v", err)
	}
	if err := validateArgsAgainstStrictSchema("test.v1", map[string]any{
		"items": []any{map[string]any{"name": "ok", "mode": "bogus"}},
	}, refSchema); err == nil {
		t.Fatal("invalid enum inside $ref item must be rejected")
	}
	if err := validateArgsAgainstStrictSchema("test.v1", map[string]any{
		"items": []any{map[string]any{"name": "ok", "extra": true}},
	}, refSchema); err == nil {
		t.Fatal("unknown field inside $ref item with additionalProperties=false must be rejected")
	}
}

func TestW2R4ManifestAmbiguityPropagationAndOffloadBinding(t *testing.T) {
	t.Run("--manifest inside ambiguous somewhere.toml + forge.env.ts directory fails closed", func(t *testing.T) {
		ambigDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(ambigDir, "somewhere.toml"), []byte("[workspace]\nname = \"dual\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ambigDir, "somewhere.env.ts"), []byte("export default {};\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		wfDir := filepath.Join(ambigDir, ".somewhere")
		if err := os.MkdirAll(wfDir, 0o700); err != nil {
			t.Fatal(err)
		}
		wfPath := filepath.Join(wfDir, "workloads.yaml")
		if err := os.WriteFile(wfPath, []byte("version: 1\nworkloads:\n  check:\n    command: echo hi\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Case 1: --dir points to clean temp dir while --manifest lives inside ambiguous directory.
		cleanDir := t.TempDir()
		f := startTwelveVerbFakeDaemon(t)
		_, _, err := f.run(&recordingRunner{}, "run", "--dir", cleanDir, "--manifest", wfPath, "check")
		if err == nil || !strings.Contains(err.Error(), "SW_CONFIG_AMBIGUOUS_PROJECT_MANIFEST") {
			t.Fatalf("expected SW_CONFIG_AMBIGUOUS_PROJECT_MANIFEST from manifest dir, got %v", err)
		}
		if len(f.submitted) != 0 {
			t.Fatalf("ambiguous manifest must fail before submitting any intent: %+v", f.submitted)
		}

		// Case 2: --dir points to ambiguous directory while --manifest lives in clean directory.
		cleanWF := filepath.Join(cleanDir, "workloads.yaml")
		if err := os.WriteFile(cleanWF, []byte("version: 1\nworkloads:\n  check:\n    command: echo hi\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err = f.run(&recordingRunner{}, "run", "--dir", ambigDir, "--manifest", cleanWF, "check")
		if err == nil || !strings.Contains(err.Error(), "SW_CONFIG_AMBIGUOUS_PROJECT_MANIFEST") {
			t.Fatalf("expected SW_CONFIG_AMBIGUOUS_PROJECT_MANIFEST from workDir, got %v", err)
		}
	})

	t.Run("bound remote run passes machine + guest /workspace cwd; unbound ephemeral passes relative cwd only", func(t *testing.T) {
		dir := t.TempDir()
		tomlText := `
[workspace]
name = "shop"
workdir = "app"

[workloads.api_test]
run = "go test ./..."
cwd = "packages/api"
where = "auto"
artifacts = ["dist/report.txt"]

[workloads.root_test]
run = "go test ./..."
where = "remote"
`
		if err := os.WriteFile(filepath.Join(dir, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "dist"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "dist", "report.txt"), []byte("ok\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// 1. Unbound ephemeral run: NO machine in machines View -> omits machine, sends relative cwd ("packages/api") and omits /workspace/<slug>.
		fEph := startTwelveVerbFakeDaemon(t)
		fEph.opResult = map[string]any{"decision": "remote", "instance": "boat", "exit_status": 0}
		if _, _, err := fEph.run(&recordingRunner{}, "run", "--dir", dir, "root_test"); err != nil {
			t.Fatalf("unbound ephemeral root_test failed: %v", err)
		}
		if len(fEph.submitted) != 1 || fEph.submitted[0].Capability != capability.OffloadRunV1 {
			t.Fatalf("expected single offload.run.v1, got %+v", fEph.submitted)
		}
		rootArgs := fEph.submitted[0].Arguments
		if _, hasMachine := rootArgs["machine"]; hasMachine {
			t.Fatalf("unbound ephemeral run must not bind machine: %+v", rootArgs)
		}
		if rootArgs["cwd"] != "app" {
			t.Fatalf("unbound ephemeral run with relative workdir='app' must send relative cwd='app', got %+v", rootArgs)
		}

		// 2. Unbound ephemeral run with explicit absolute workdir -> omits cwd completely (never sends /workspace/...).
		absDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(absDir, "somewhere.toml"), []byte("[workspace]\nname = \"abs-app\"\nworkdir = \"/workspace/abs-app\"\n[workloads.t]\nrun = \"echo hi\"\nwhere = \"remote\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		fAbsEph := startTwelveVerbFakeDaemon(t)
		fAbsEph.opResult = map[string]any{"decision": "remote", "instance": "boat", "exit_status": 0}
		if _, _, err := fAbsEph.run(&recordingRunner{}, "run", "--dir", absDir, "t"); err != nil {
			t.Fatalf("unbound ephemeral absolute-workdir run failed: %v", err)
		}
		if _, hasCwd := fAbsEph.submitted[0].Arguments["cwd"]; hasCwd {
			t.Fatalf("unbound ephemeral run must omit absolute /workspace cwd, got %+v", fAbsEph.submitted[0].Arguments)
		}

		// 3. Bound workspace run: machine exists in machines View -> binds machine AND passes /workspace/shop/packages/api + artifacts.
		fBound := startTwelveVerbFakeDaemon(t)
		slug := inferProjectWorkspaceTarget(dir)
		qualified := "docker/" + slug
		fBound.views["machines"] = []map[string]any{
			{"source": "docker", "current": map[string]any{
				"host": "local", "machine": qualified, "provider_instance": "docker", "observed": "running",
				"fleet": map[string]any{"name": slug, "provider": "docker", "state": "running"},
			}},
		}
		// Compute exact sha256 of "ok\n" = 9d5e3ecdeb4ccb3b2d1b2c0c4b... wait use actual hash via verifyRunArtifacts helper test below;
		// here test root_test (no artifacts) AND api_test (with matching output_artifacts sha256).
		fBound.opResult = map[string]any{
			"decision": "remote",
			"instance": "docker",
			"artifacts": []any{
				map[string]any{"ref": "art_01", "content": "text/plain", "bytes": 3},
			},
			"output_artifacts": []any{
				map[string]any{"path": "dist/report.txt", "sha256": "sha256:6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"},
			},
		}
		// Write "1" whose SHA-256 is 6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b.
		if err := os.WriteFile(filepath.Join(dir, "dist", "report.txt"), []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := fBound.run(&recordingRunner{}, "run", "--dir", dir, "api_test"); err != nil {
			t.Fatalf("bound api_test failed: %v", err)
		}
		boundArgs := fBound.submitted[0].Arguments
		if boundArgs["machine"] != qualified {
			t.Fatalf("bound run machine = %v, want %q", boundArgs["machine"], qualified)
		}
		if boundArgs["cwd"] != "/workspace/shop/packages/api" {
			t.Fatalf("bound run cwd = %v, want /workspace/shop/packages/api", boundArgs["cwd"])
		}
		arts, _ := boundArgs["artifacts"].([]any)
		if len(arts) != 1 || arts[0] != "dist/report.txt" {
			t.Fatalf("offload.run.v1 must forward declared artifacts, got %+v", boundArgs)
		}
	})
}

func TestW2R4SingleContextAnchorAndFullstackServiceCwdAlignment(t *testing.T) {
	t.Run("Dependencies.ContextName override matches both HTTP X-Sw-Context and PlanTrust.Context", func(t *testing.T) {
		t.Setenv("SOMEWHERE_CONTEXT", "")
		t.Setenv("SOMEWHERE_CONTEXT", "")
		base := t.TempDir()
		projDir := filepath.Join(base, "repo")
		if err := os.MkdirAll(projDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(projDir, "somewhere.toml"), []byte("[workspace]\nname = \"ctx-app\"\n[requires]\ndestinations = [\"api.example.com\"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(base, "forge.yaml")
		cfgYAML := "default_context: default\ncontexts:\n  default:\n    directories:\n      - " + projDir + "\n"
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		f := startTwelveVerbFakeDaemon(t)
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok", "primary": true, "economics": map[string]any{"billing_model": "local_free"}}},
		}
		if _, _, err := f.runWithDeps(Dependencies{ContextName: "override-ctx"}, "--config", cfgPath, "up", "--dir", projDir); err != nil {
			t.Fatalf("up with Dependencies.ContextName failed: %v", err)
		}
		trustMap, _ := f.submitted[0].Arguments["trust"].(map[string]any)
		if trustMap["context"] != "override-ctx" {
			t.Fatalf("PlanTrust.Context = %v, want override-ctx", trustMap["context"])
		}
		f.mu.Lock()
		headers := append([]string(nil), f.allCtxHeaders...)
		f.mu.Unlock()
		if len(headers) == 0 {
			t.Fatal("expected recorded X-Sw-Context headers")
		}
		for _, h := range headers {
			if h != "override-ctx" {
				t.Fatalf("every HTTP X-Sw-Context header must equal override-ctx, got %v", headers)
			}
		}
	})

	t.Run("fullstack-services-workloads.toml aligns per-service relative cwd onto syncDir and qualifies needs machine", func(t *testing.T) {
		_, thisFile, _, ok := runtime.Caller(0)
		if !ok {
			t.Fatal("runtime.Caller failed")
		}
		fixturePath := filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "..", "core", "config", "testdata", "project-manifest", "fullstack-services-workloads.toml")
		rawFixture, err := os.ReadFile(fixturePath)
		if err != nil {
			t.Fatalf("read fullstack fixture: %v", err)
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "somewhere.toml"), rawFixture, 0o600); err != nil {
			t.Fatal(err)
		}

		f := startTwelveVerbFakeDaemon(t)
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok", "primary": true, "economics": map[string]any{"billing_model": "local_free"}}},
		}

		// 1. up --plan -o json aligns both svc-api-ensure and svc-web-ensure cwd onto /workspace/fullstack-demo.
		stdout, _, err := f.run(nil, "up", "--plan", "--dir", dir, "-o", "json")
		if err != nil {
			t.Fatalf("up --plan on fullstack fixture failed: %v", err)
		}
		var plan config.SwPlanV1
		if err := json.Unmarshal([]byte(stdout), &plan); err != nil {
			t.Fatalf("parse up --plan output: %v\n%s", err, stdout)
		}
		gotCwd := map[string]any{}
		for _, s := range plan.Steps {
			if s.ID == "svc-api-ensure" || s.ID == "svc-web-ensure" {
				gotCwd[s.ID] = s.Arguments["cwd"]
			}
		}
		if gotCwd["svc-api-ensure"] != "/workspace/fullstack-demo/packages/api" {
			t.Fatalf("up --plan svc-api-ensure cwd = %v, want /workspace/fullstack-demo/packages/api", gotCwd["svc-api-ensure"])
		}
		if gotCwd["svc-web-ensure"] != "/workspace/fullstack-demo/app" {
			t.Fatalf("up --plan svc-web-ensure cwd = %v, want /workspace/fullstack-demo/app", gotCwd["svc-web-ensure"])
		}

		// 2. Live up also sends aligned per-service cwd in final plan.apply.v1.
		if _, _, err := f.run(nil, "up", "--dir", dir); err != nil {
			t.Fatalf("live up on fullstack fixture failed: %v", err)
		}
		var lastPlanArgs map[string]any
		for _, sub := range f.submitted {
			if sub.Capability == capability.PlanApplyV1 {
				lastPlanArgs = sub.Arguments
			}
		}
		stepsRaw, _ := lastPlanArgs["steps"].([]any)
		liveCwd := map[string]any{}
		for _, raw := range stepsRaw {
			m, _ := raw.(map[string]any)
			id, _ := m["id"].(string)
			argsMap, _ := m["arguments"].(map[string]any)
			if id == "svc-api-ensure" || id == "svc-web-ensure" {
				liveCwd[id] = argsMap["cwd"]
			}
		}
		if liveCwd["svc-api-ensure"] != "/workspace/fullstack-demo/packages/api" || liveCwd["svc-web-ensure"] != "/workspace/fullstack-demo/app" {
			t.Fatalf("live up aligned service cwds mismatch: %+v", liveCwd)
		}

		// 3. run test with needs=["db","api"] resolves qualified docker/<slug> from machines View and aligns svc-api-ensure cwd.
		fRun := startTwelveVerbFakeDaemon(t)
		projSlug := inferProjectWorkspaceTarget(dir)
		qualified := "docker/" + projSlug
		fRun.views["machines"] = []map[string]any{
			{"source": "docker", "current": map[string]any{
				"host": "local", "machine": qualified, "provider_instance": "docker", "observed": "running",
				"fleet": map[string]any{"name": projSlug, "provider": "docker", "state": "running"},
			}},
		}
		for _, rel := range []string{"test-results/junit.xml", "coverage/lcov.info"} {
			full := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte("1"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		const oneHash = "sha256:6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"
		fRun.opResult = map[string]any{
			"decision": "remote",
			"instance": "docker",
			"output_artifacts": []any{
				map[string]any{"path": "test-results/junit.xml", "sha256": oneHash},
				map[string]any{"path": "coverage/lcov.info", "sha256": oneHash},
			},
		}
		if _, _, err := fRun.run(&recordingRunner{}, "run", "--dir", dir, "test"); err != nil {
			t.Fatalf("run test on fullstack fixture failed: %v", err)
		}
		if len(fRun.submitted) != 2 || fRun.submitted[0].Capability != capability.PlanApplyV1 || fRun.submitted[1].Capability != capability.OffloadRunV1 {
			t.Fatalf("expected plan.apply.v1 + offload.run.v1, got %+v", fRun.submitted)
		}
		runSteps, _ := fRun.submitted[0].Arguments["steps"].([]any)
		var apiStepMachine, apiStepCwd any
		for _, raw := range runSteps {
			m, _ := raw.(map[string]any)
			if m["id"] == "svc-api-ensure" {
				argsMap, _ := m["arguments"].(map[string]any)
				apiStepMachine = argsMap["machine"]
				apiStepCwd = argsMap["cwd"]
			}
		}
		if apiStepMachine != qualified || apiStepCwd != "/workspace/fullstack-demo/packages/api" {
			t.Fatalf("run needs svc-api-ensure machine=%v cwd=%v, want machine=%q cwd=/workspace/fullstack-demo/packages/api", apiStepMachine, apiStepCwd, qualified)
		}

		// 4. Ad-hoc up --plan uses idempotent_write for machine.create.v1.
		gitRepo := t.TempDir()
		if err := os.Mkdir(filepath.Join(gitRepo, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
		adHocOut, _, err := f.run(nil, "up", "--plan", "--dir", gitRepo, "-o", "json")
		if err != nil {
			t.Fatalf("ad-hoc up --plan failed: %v", err)
		}
		var adHocPlan config.SwPlanV1
		if err := json.Unmarshal([]byte(adHocOut), &adHocPlan); err != nil {
			t.Fatalf("parse ad-hoc plan: %v", err)
		}
		if len(adHocPlan.Steps) != 1 || adHocPlan.Steps[0].EffectClass != "idempotent_write" {
			t.Fatalf("ad-hoc up --plan sandbox-create must use idempotent_write, got %+v", adHocPlan.Steps)
		}
	})
}
