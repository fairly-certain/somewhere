package cli

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
)

func TestW2R7DirectCheckoutClaimAndFailClosedClaimsView(t *testing.T) {
	t.Run("up submits claims.assert.v1 directly and fails if registry/claims assertion fails", func(t *testing.T) {
		projDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(projDir, "somewhere.toml"), []byte("[workspace]\nname = \"direct-claim\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(projDir, "app.txt"), []byte("ok\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Remove claims.assert.v1 from fake daemon's registry so submitting directly fails
		// instead of silently skipping via daemonOffersCapability.
		f := startTwelveVerbFakeDaemon(t)
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok", "primary": true, "economics": map[string]any{"billing_model": "local_free"}}},
		}
		filtered := make([]map[string]any, 0, len(f.registryEntries))
		for _, e := range f.registryEntries {
			if e["capability"] != capability.ClaimsAssertV1 {
				filtered = append(filtered, e)
			}
		}
		f.registryEntries = filtered

		if _, _, err := f.run(nil, "up", "--dir", projDir); err == nil {
			t.Fatal("up must fail closed when claims.assert.v1 is unavailable instead of silently skipping")
		}
	})

	t.Run("down --destroy fails closed when claims View read errors", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		f.enableCapability(capability.WorkspaceGitObserveV1)
		f.views["machines"] = []map[string]any{
			{"source": "boat", "current": map[string]any{
				"host": "local", "machine": "boat/demo", "provider_instance": "boat", "observed": "running",
				"fleet": map[string]any{"name": "demo", "provider": "boat", "state": "running"},
			}},
		}
		f.viewErrStatus["claims"] = http.StatusInternalServerError

		if _, _, err := f.run(nil, "down", "demo", "--destroy"); err == nil || !strings.Contains(err.Error(), "SW_DOWN_DIRTY_WORKSPACE") {
			t.Fatalf("claims View HTTP 500 must fail closed on down --destroy without --force, got %v", err)
		}
		if len(f.submitted) != 0 {
			t.Fatalf("must not submit machine.delete.v1 when claims View read fails: %+v", f.submitted)
		}
	})
}

func TestW2R7BoundOffloadPassesCheckoutDirForAbsoluteWorkdir(t *testing.T) {
	dir := t.TempDir()
	tomlText := `
[workspace]
name = "opt-app"
workdir = "/opt/app"

[workloads.build]
run = "make"
cwd = "packages/api"
where = "auto"
artifacts = ["packages/api/dist/out.txt"]
`
	if err := os.WriteFile(filepath.Join(dir, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
		t.Fatal(err)
	}
	slug := inferProjectWorkspaceTarget(dir)
	qualified := "docker/" + slug

	payload := []byte("opt-app-artifact\n")
	sum := sha256.Sum256(payload)
	goodHex := hex.EncodeToString(sum[:])

	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{
		{"source": "docker", "current": map[string]any{
			"host": "local", "machine": qualified, "provider_instance": "docker", "observed": "running",
			"fleet": map[string]any{"name": slug, "provider": "docker", "state": "running"},
		}},
	}
	f.opResult = map[string]any{
		"decision": "remote",
		"instance": "docker",
		"output_artifacts": []any{
			map[string]any{
				"path":           "packages/api/dist/out.txt",
				"sha256":         "sha256:" + goodHex,
				"content_base64": base64.StdEncoding.EncodeToString(payload),
			},
		},
	}

	if _, _, err := f.run(&recordingRunner{}, "run", "--dir", dir, "build"); err != nil {
		t.Fatalf("bound offload run with workdir=/opt/app failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.OffloadRunV1 {
		t.Fatalf("expected single offload.run.v1 intent, got %+v", f.submitted)
	}
	args := f.submitted[0].Arguments
	if args["machine"] != qualified {
		t.Fatalf("machine = %v, want %q", args["machine"], qualified)
	}
	if args["checkout_dir"] != "/opt/app" {
		t.Fatalf("checkout_dir = %v, want /opt/app", args["checkout_dir"])
	}
	if args["cwd"] != "/opt/app/packages/api" {
		t.Fatalf("cwd = %v, want /opt/app/packages/api", args["cwd"])
	}
	gotBytes, err := os.ReadFile(filepath.Join(dir, "packages", "api", "dist", "out.txt"))
	if err != nil || string(gotBytes) != string(payload) {
		t.Fatalf("materialized artifact mismatch: got=%q err=%v", string(gotBytes), err)
	}
}

func TestW2R7FlagAwareStartupContextDiscovery(t *testing.T) {
	t.Setenv("SOMEWHERE_CONTEXT", "")
	t.Setenv("SOMEWHERE_CONTEXT", "")

	runCase := func(t *testing.T, name string, makeArgs func(tmp string) (dirPath string, cliArgs []string)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			tmp := t.TempDir()
			t.Chdir(tmp)
			dirPath, cliArgs := makeArgs(tmp)
			if err := os.MkdirAll(dirPath, 0o700); err != nil {
				t.Fatal(err)
			}
			tomlText := "[workspace]\nname = \"flag-app\"\n[requires]\ndestinations = [\"api.example.com\"]\n"
			if err := os.WriteFile(filepath.Join(dirPath, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dirPath, "marker.txt"), []byte("synced\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			f := startTwelveVerbFakeDaemon(t)
			f.views["providers"] = []map[string]any{
				{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok", "primary": true, "economics": map[string]any{"billing_model": "local_free"}}},
			}

			cmd := NewRootCommand(Dependencies{
				DaemonSocket:      f.socket,
				IntentDir:         f.intentsDir,
				MountRegistry:     true,
				RegistryCachePath: filepath.Join(t.TempDir(), "registry.json"),
				StartupArgs:       cliArgs,
			})
			cmd.SetArgs(cliArgs)
			if err := cmd.Execute(); err != nil {
				t.Fatalf("up failed for args %v: %v", cliArgs, err)
			}

			f.mu.Lock()
			regHeaders := append([]string(nil), f.registryHeaders...)
			allHeaders := append([]string(nil), f.allCtxHeaders...)
			f.mu.Unlock()

			if len(regHeaders) == 0 {
				t.Fatal("expected registry discovery header")
			}
			for _, h := range regHeaders {
				if h != "alpha" {
					t.Fatalf("registry discovery header = %v, want ['alpha'] (must NOT parse --dir value as --context)", regHeaders)
				}
			}
			for _, h := range allHeaders {
				if h != "alpha" {
					t.Fatalf("every HTTP X-Sw-Context header must be 'alpha', got %v", allHeaders)
				}
			}
			trustMap, _ := f.submitted[0].Arguments["trust"].(map[string]any)
			if trustMap["context"] != "alpha" {
				t.Fatalf("PlanTrust.Context = %v, want 'alpha'", trustMap["context"])
			}
			// Verify the literal "--context=beta" project root was synced and recorded.
			foundSyncedClaim := false
			wantRoot := canonicalProjectRoot(dirPath)
			for _, sub := range f.submitted {
				if sub.Capability == capability.ClaimsAssertV1 && sub.Arguments["type"] == workspaceCheckoutClaimType {
					obj, _ := sub.Arguments["object"].(map[string]any)
					val, _ := obj["value"].(map[string]any)
					if canonicalProjectRoot(val["project_root"].(string)) == wantRoot {
						foundSyncedClaim = true
					}
				}
			}
			if !foundSyncedClaim {
				t.Fatalf("expected workspace.checkout claim recording synced project_root %q, got %+v", wantRoot, f.submitted)
			}
		})
	}

	runCase(t, "literal --dir --context=beta preserves context alpha", func(tmp string) (string, []string) {
		return filepath.Join(tmp, "--context=beta"), []string{"--context", "alpha", "up", "--dir", "--context=beta"}
	})
	runCase(t, "absolute path ending in --context=beta preserves context alpha", func(tmp string) (string, []string) {
		full := filepath.Join(tmp, "--context=beta")
		return full, []string{"--context", "alpha", "up", "--dir", full}
	})

	t.Run("stops at -- separator and keeps last repeated --context", func(t *testing.T) {
		root := NewRootCommand(Dependencies{})
		ctxVal, _, _ := parseStartupDiscoveryFlags(root, []string{"--context", "alpha", "run", "--", "--context", "beta"}, true)
		if ctxVal != "alpha" {
			t.Fatalf("flag after -- must be ignored: got %q, want alpha", ctxVal)
		}
		ctxVal2, _, dirVal2 := parseStartupDiscoveryFlags(root, []string{"--context", "alpha", "--context", "beta", "up", "--dir", "/tmp/x"}, true)
		if ctxVal2 != "beta" || dirVal2 != "/tmp/x" {
			t.Fatalf("repeated --context got (%q, %q), want (beta, /tmp/x)", ctxVal2, dirVal2)
		}
	})
}
