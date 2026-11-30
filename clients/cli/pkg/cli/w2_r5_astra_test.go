package cli

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestW2R5ExplicitMachineCheckoutGuard(t *testing.T) {
	projDir := t.TempDir()
	tomlText := "[workspace]\nname = \"explicit-app\"\n"
	if err := os.WriteFile(filepath.Join(projDir, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	f := startTwelveVerbFakeDaemon(t)
	f.enableCapability(capability.WorkspaceGitObserveV1)
	f.views["providers"] = []map[string]any{
		{"current": map[string]any{
			"instance": "docker", "kind": "docker", "health": "ok", "primary": true,
			"economics": map[string]any{"billing_model": "local_free"},
		}},
	}

	// 1. `up custom-box` inside project dir records durable workspace.checkout claim on docker/custom-box.
	if _, _, err := f.run(nil, "up", "custom-box", "--dir", projDir); err != nil {
		t.Fatalf("up custom-box failed: %v", err)
	}
	foundClaim := false
	for _, sub := range f.submitted {
		if sub.Capability == capability.ClaimsAssertV1 && sub.Arguments["type"] == workspaceCheckoutClaimType {
			foundClaim = true
			if sub.Arguments["subject"] != "docker/custom-box" {
				t.Fatalf("workspace.checkout claim subject = %v, want docker/custom-box", sub.Arguments["subject"])
			}
		}
	}
	if !foundClaim {
		t.Fatalf("expected claims.assert.v1 workspace.checkout after up custom-box, got %+v", f.submitted)
	}

	// Register docker/custom-box in machines View for `down custom-box --destroy`.
	f.views["machines"] = []map[string]any{
		{"source": "docker", "current": map[string]any{
			"host": "local", "machine": "docker/custom-box", "provider_instance": "docker", "observed": "running",
			"fleet": map[string]any{"name": "custom-box", "provider": "docker", "state": "running"},
		}},
	}

	// 2. From an UNRELATED temp directory, `down custom-box --destroy` must still enforce
	//    `/workspace/explicit-app` via the persisted claim and REFUSE when only `/workspace/other` is clean!
	otherDir := t.TempDir()
	t.Chdir(otherDir)
	f.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
		if in.Capability == capability.WorkspaceGitObserveV1 {
			return contract.OperationStateSucceeded, map[string]any{
				"machines_observed": 1,
				"claims": []any{
					map[string]any{"subject": "machine/custom-box/repo/other/checkout/main", "resource": "machine/custom-box", "type": "path", "object": map[string]any{"kind": "value", "value": "/workspace/other"}},
					map[string]any{"subject": "machine/custom-box/repo/other/checkout/main", "resource": "machine/custom-box", "type": "checked_out", "object": map[string]any{"subject": "machine/custom-box/repo/other/branch/main"}},
					map[string]any{"subject": "machine/custom-box/repo/other/checkout/main", "resource": "machine/custom-box", "type": "dirty", "object": map[string]any{"kind": "value", "value": 0}},
					map[string]any{"subject": "machine/custom-box/repo/other/checkout/main", "resource": "machine/custom-box", "type": "ahead", "object": map[string]any{"kind": "value", "value": 0}},
				},
				"probe_errors": []any{},
			}
		}
		return contract.OperationStateSucceeded, map[string]any{"ok": true}
	}
	if _, _, err := f.run(nil, "down", "custom-box", "--destroy"); err == nil || !strings.Contains(err.Error(), "SW_DOWN_DIRTY_WORKSPACE") {
		t.Fatalf("down custom-box --destroy with only /workspace/other clean must fail closed, got %v", err)
	}

	// 3. Even WITHOUT any persisted claim, running `down custom-box --destroy` from inside
	//    projDir (without --dir) must NOT drop `/workspace/explicit-app`!
	fNoClaim := startTwelveVerbFakeDaemon(t)
	fNoClaim.enableCapability(capability.WorkspaceGitObserveV1)
	fNoClaim.views["machines"] = f.views["machines"]
	fNoClaim.intentHook = f.intentHook
	t.Chdir(projDir)
	if _, _, err := fNoClaim.run(nil, "down", "custom-box", "--destroy"); err == nil || !strings.Contains(err.Error(), "SW_DOWN_DIRTY_WORKSPACE") {
		t.Fatalf("down custom-box --destroy from project dir without claim must still require /workspace/explicit-app, got %v", err)
	}
	if roots, _ := fNoClaim.submitted[0].Arguments["roots"].([]any); len(roots) != 1 || roots[0] != "/workspace" {
		t.Fatalf("expected collapsed non-overlapping roots [/workspace], got %+v", roots)
	}
}

func TestW2R5MultiShardEphemeralStoppedMachineAndArtifactMaterialization(t *testing.T) {
	dir := t.TempDir()
	tomlText := `
[workspace]
name = "shard-app"
workdir = "app"

[workloads.sharded_remote]
run = "go test ./..."
cwd = "packages/api"
where = "remote"
shards = 4

[workloads.ws_only]
run = "go test ./..."
where = "auto"

[workloads.api_art]
run = "go test ./..."
cwd = "packages/api"
where = "remote"
artifacts = ["packages/api/dist/out.txt"]
`
	if err := os.WriteFile(filepath.Join(dir, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
		t.Fatal(err)
	}
	slug := inferProjectWorkspaceTarget(dir)

	// 1. Multi-shard explicit remote workload does NOT auto-bind the running workspace machine.
	fShard := startTwelveVerbFakeDaemon(t)
	fShard.views["machines"] = []map[string]any{
		{"source": "docker", "current": map[string]any{
			"host": "local", "machine": "docker/" + slug, "provider_instance": "docker", "observed": "running",
			"fleet": map[string]any{"name": slug, "provider": "docker", "state": "running"},
		}},
	}
	fShard.opResult = map[string]any{"decision": "remote", "instance": "boat", "exit_status": 0}
	if _, _, err := fShard.run(&recordingRunner{}, "run", "--dir", dir, "sharded_remote"); err != nil {
		t.Fatalf("sharded_remote failed: %v", err)
	}
	args := fShard.submitted[0].Arguments
	if _, hasMachine := args["machine"]; hasMachine {
		t.Fatalf("multi-shard remote workload must fan out ephemeral sandboxes without binding machine: %+v", args)
	}
	if args["shards"] != float64(4) || args["cwd"] != "packages/api" {
		t.Fatalf("expected shards=4 and relative cwd=packages/api, got %+v", args)
	}

	// 2. Stopped workspace machine MUST NOT be bound as running.
	fStopped := startTwelveVerbFakeDaemon(t)
	fStopped.views["machines"] = []map[string]any{
		{"source": "docker", "current": map[string]any{
			"host": "local", "machine": "docker/" + slug, "provider_instance": "docker", "observed": "stopped",
			"fleet": map[string]any{"name": slug, "provider": "docker", "state": "stopped"},
		}},
	}
	if _, _, err := fStopped.run(&recordingRunner{}, "run", "--dir", dir, "--where", "workspace", "ws_only"); err == nil || !strings.Contains(err.Error(), "SW_RUN_WORKSPACE_NOT_FOUND") {
		t.Fatalf("stopped workspace machine must not satisfy --where workspace, got %v", err)
	}

	// 3. Project-root-relative artifact path with content_base64:
	//    (a) mismatched SHA-256 fails closed BEFORE writing anything to disk.
	payload := []byte("verified-remote-artifact\n")
	sum := sha256.Sum256(payload)
	goodHex := hex.EncodeToString(sum[:])
	b64 := base64.StdEncoding.EncodeToString(payload)
	outFile := filepath.Join(dir, "packages", "api", "dist", "out.txt")

	fBadArt := startTwelveVerbFakeDaemon(t)
	fBadArt.opResult = map[string]any{
		"decision": "remote",
		"instance": "boat",
		"output_artifacts": []any{
			map[string]any{
				"path":           "packages/api/dist/out.txt",
				"sha256":         "sha256:" + strings.Repeat("f", 64),
				"content_base64": b64,
			},
		},
	}
	if _, _, err := fBadArt.run(&recordingRunner{}, "run", "--dir", dir, "api_art"); err == nil || !strings.Contains(err.Error(), "SW_RUN_ARTIFACT_DIGEST") {
		t.Fatalf("mismatched content_base64 sha256 must fail closed, got %v", err)
	}
	if _, statErr := os.Stat(outFile); !os.IsNotExist(statErr) {
		t.Fatalf("mismatched content_base64 must NEVER touch disk, statErr=%v", statErr)
	}

	//    (b) valid SHA-256 materializes atomically at <projectRoot>/packages/api/dist/out.txt!
	fGoodArt := startTwelveVerbFakeDaemon(t)
	fGoodArt.opResult = map[string]any{
		"decision": "remote",
		"instance": "boat",
		"output_artifacts": []any{
			map[string]any{
				"path":           "packages/api/dist/out.txt",
				"sha256":         "sha256:" + goodHex,
				"content_base64": b64,
			},
		},
	}
	if _, _, err := fGoodArt.run(&recordingRunner{}, "run", "--dir", dir, "api_art"); err != nil {
		t.Fatalf("valid content_base64 artifact materialization failed: %v", err)
	}
	gotBytes, err := os.ReadFile(outFile)
	if err != nil || string(gotBytes) != string(payload) {
		t.Fatalf("materialized artifact at %s = %q err=%v, want %q", outFile, string(gotBytes), err, string(payload))
	}
}

func TestW2R5FrozenStartupContextAcrossRegistryAndExecution(t *testing.T) {
	t.Setenv("SOMEWHERE_CONTEXT", "")
	t.Setenv("SOMEWHERE_CONTEXT", "")

	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
	cfgDir := config.ConfigDir(fakeHome)
	if _, err := config.WriteActiveContext(cfgDir, "work"); err != nil {
		t.Fatalf("write initial active-context: %v", err)
	}

	projDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(projDir, "somewhere.toml"), []byte("[workspace]\nname = \"frozen-app\"\n[requires]\ndestinations = [\"api.example.com\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(projDir)

	f := startTwelveVerbFakeDaemon(t)
	f.views["providers"] = []map[string]any{
		{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok", "primary": true, "economics": map[string]any{"billing_model": "local_free"}}},
	}

	// Construct root command with MountRegistry=true -> probes GET /v1/views/registry under "work".
	cmd := NewRootCommand(Dependencies{
		DaemonSocket:      f.socket,
		IntentDir:         f.intentsDir,
		MountRegistry:     true,
		RegistryCachePath: filepath.Join(t.TempDir(), "registry.json"),
	})

	// Mutate active-context on disk MID-INVOCATION (between registry discovery and command execution)!
	if _, err := config.WriteActiveContext(cfgDir, "personal"); err != nil {
		t.Fatalf("mutate active-context: %v", err)
	}

	cmd.SetArgs([]string{"up", "--dir", projDir})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("up after mid-invocation active-context mutation failed: %v", err)
	}

	f.mu.Lock()
	regHeaders := append([]string(nil), f.registryHeaders...)
	allHeaders := append([]string(nil), f.allCtxHeaders...)
	f.mu.Unlock()
	if len(regHeaders) == 0 || regHeaders[0] != "work" {
		t.Fatalf("registry discovery must use startup context 'work', got %v", regHeaders)
	}
	for _, h := range allHeaders {
		if h != "work" {
			t.Fatalf("every HTTP X-Sw-Context header must stay frozen on 'work', got %v", allHeaders)
		}
	}
	trustMap, _ := f.submitted[0].Arguments["trust"].(map[string]any)
	if trustMap["context"] != "work" {
		t.Fatalf("PlanTrust.Context = %v, want frozen startup context 'work'", trustMap["context"])
	}
}
