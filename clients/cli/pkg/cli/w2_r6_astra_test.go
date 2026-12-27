package cli

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestW2R6DestroyGuardHardeningAndExactNumerics(t *testing.T) {
	t.Run("recordWorkspaceCheckoutClaim error fails up in both project and ad-hoc modes", func(t *testing.T) {
		projDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(projDir, "somewhere.toml"), []byte("[workspace]\nname = \"claim-fail\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		f := startTwelveVerbFakeDaemon(t)
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok", "primary": true, "economics": map[string]any{"billing_model": "local_free"}}},
		}
		f.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
			if in.Capability == capability.ClaimsAssertV1 {
				return contract.OperationStateFailed, map[string]any{"message": "claim assertion refused"}
			}
			if in.Capability == capability.MachineExecV1 {
				return contract.OperationStateSucceeded, map[string]any{"ok": true, "status": float64(0)}
			}
			return contract.OperationStateSucceeded, map[string]any{"ok": true}
		}
		if _, _, err := f.run(nil, "up", "--dir", projDir); err == nil || !strings.Contains(err.Error(), "claim assertion refused") {
			t.Fatalf("project up must propagate claims.assert.v1 failure, got %v", err)
		}

		gitDir := t.TempDir()
		if err := os.Mkdir(filepath.Join(gitDir, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.run(nil, "up", "--dir", gitDir); err == nil || !strings.Contains(err.Error(), "claim assertion refused") {
			t.Fatalf("ad-hoc up must propagate claims.assert.v1 failure, got %v", err)
		}
	})

	t.Run("rowMatchesMachineExact matches subject even when real daemon resource is provider segment", func(t *testing.T) {
		row := viewMachine{Machine: "docker/custom-box", ProviderInstance: "docker"}
		row.Fleet.Name = "custom-box"

		// Real forged Subject::resource() stamps resource="docker" for "docker/custom-box" and its repo checkouts.
		checkoutClaim := map[string]any{
			"subject":  "docker/custom-box",
			"resource": "docker",
			"type":     workspaceCheckoutClaimType,
		}
		if !rowMatchesMachineExact(checkoutClaim, row) {
			t.Fatal("rowMatchesMachineExact must match subject=docker/custom-box even when resource=docker")
		}
		gitClaim := map[string]any{
			"subject":  "docker/custom-box/repo/app/checkout/main",
			"resource": "docker",
			"type":     "dirty",
		}
		if !rowMatchesMachineExact(gitClaim, row) {
			t.Fatal("rowMatchesMachineExact must match subject=docker/custom-box/repo/... even when resource=docker")
		}
		otherClaim := map[string]any{
			"subject":  "docker/other-box/repo/app/checkout/main",
			"resource": "docker",
			"type":     "dirty",
		}
		if rowMatchesMachineExact(otherClaim, row) {
			t.Fatal("rowMatchesMachineExact must NOT match a different machine sharing resource=docker")
		}
	})

	t.Run("fake daemon rejects unregistered claim types with HTTP 400", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		client := &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", f.socket)
				},
			},
			Timeout: 5 * time.Second,
		}
		body := `{"key":"cli-claim-bad-1","capability":"claims.assert.v1","arguments":{"subject":"docker/box","type":"typo.unregistered","object":{"kind":"value","value":"x"}}}`
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://forged/v1/intents", strings.NewReader(body))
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
			t.Fatalf("unregistered claim type returned HTTP %d, want 400", resp.StatusCode)
		}
	})

	t.Run("collapseOverlappingRoots removes descendants without dropping sibling /workspace coverage", func(t *testing.T) {
		cases := []struct {
			in   []string
			want []string
		}{
			{
				in:   []string{"/workspace", "/workspace/explicit-app"},
				want: []string{"/workspace"},
			},
			{
				in:   []string{"/workspace", "/opt/work", "/opt/work/sub"},
				want: []string{"/opt/work", "/workspace"},
			},
			{
				in:   []string{"/workspace", "/"},
				want: []string{"/"},
			},
			{
				in:   []string{"/workspace", "/workspace-other"},
				want: []string{"/workspace", "/workspace-other"},
			},
		}
		for _, tc := range cases {
			got := collapseOverlappingRoots(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("collapseOverlappingRoots(%v) = %v, want %v", tc.in, got, tc.want)
			}
		}
	})

	t.Run("parseNonNegativeExactInt rejects float64 2^63 overflow and accepts 2^53", func(t *testing.T) {
		if _, ok := parseNonNegativeExactInt(math.Ldexp(1, 63)); ok {
			t.Fatal("math.Ldexp(1, 63) must be rejected (would overflow int64)")
		}
		if _, ok := parseNonNegativeExactInt(float64(math.MaxInt)); ok {
			t.Fatal("float64(math.MaxInt) rounds to 2^63 on 64-bit and must be rejected")
		}
		if v, ok := parseNonNegativeExactInt(float64(1 << 53)); !ok || v != (1<<53) {
			t.Fatalf("float64(1<<53) = (%d, %v), want (%d, true)", v, ok, 1<<53)
		}
		if _, ok := parseNonNegativeExactInt(-1); ok {
			t.Fatal("negative int must be rejected")
		}
		if _, ok := parseNonNegativeExactInt(0.5); ok {
			t.Fatal("fractional float64 must be rejected")
		}
	})
}

func TestW2R6RetainedOffloadHydrationSymlinkEscapeAndZeroByteArtifact(t *testing.T) {
	t.Run("hydrates >2KiB retained parent offload.run.v1 result and materializes verified 3KiB artifact", func(t *testing.T) {
		dir := t.TempDir()
		tomlText := `
[workspace]
name = "big-art"

[workloads.build]
run = "make dist"
where = "remote"
artifacts = ["dist/bundle.bin"]
`
		if err := os.WriteFile(filepath.Join(dir, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
			t.Fatal(err)
		}
		payload := []byte(strings.Repeat("forge-verified-artifact-line-0123456789\n", 80)) // > 3 KiB
		sum := sha256.Sum256(payload)
		goodHex := hex.EncodeToString(sum[:])
		b64 := base64.StdEncoding.EncodeToString(payload)

		f := startTwelveVerbFakeDaemon(t)
		f.opResult = map[string]any{
			"artifacts": []any{
				map[string]any{"ref": "art_big", "content": "sha256:" + goodHex, "bytes": 5000},
			},
		}
		f.evidenceObjects["art_big"] = map[string]any{
			"decision": "remote",
			"instance": "boat",
			"output_artifacts": []any{
				map[string]any{
					"path":           "dist/bundle.bin",
					"sha256":         "sha256:" + goodHex,
					"content_base64": b64,
				},
			},
		}

		if _, _, err := f.run(&recordingRunner{}, "run", "--dir", dir, "build"); err != nil {
			t.Fatalf("hydrated >2KiB offload run failed: %v", err)
		}
		gotBytes, err := os.ReadFile(filepath.Join(dir, "dist", "bundle.bin"))
		if err != nil || string(gotBytes) != string(payload) {
			t.Fatalf("hydrated artifact mismatch: len=%d err=%v, want len=%d", len(gotBytes), err, len(payload))
		}
	})

	t.Run("rejects symlinked parent directory on both write and read without escaping baseDir", func(t *testing.T) {
		baseDir := t.TempDir()
		outsideDir := t.TempDir()
		if err := os.Symlink(outsideDir, filepath.Join(baseDir, "dist")); err != nil {
			t.Fatalf("create symlinked parent: %v", err)
		}
		payload := []byte("secret-write")
		sum := sha256.Sum256(payload)
		goodHex := hex.EncodeToString(sum[:])

		resWrite := map[string]any{
			"output_artifacts": []any{
				map[string]any{
					"path":           "dist/pwn.txt",
					"sha256":         "sha256:" + goodHex,
					"content_base64": base64.StdEncoding.EncodeToString(payload),
				},
			},
		}
		if _, err := verifyRunArtifacts(contract.Operation{Result: &resWrite}, []string{"dist/pwn.txt"}, baseDir, false); err == nil || !strings.Contains(err.Error(), "SW_RUN_ARTIFACT_UNDECLARED") {
			t.Fatalf("symlinked parent write must fail closed with SW_RUN_ARTIFACT_UNDECLARED, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(outsideDir, "pwn.txt")); !os.IsNotExist(statErr) {
			t.Fatalf("symlinked parent write MUST NOT touch outside directory, statErr=%v", statErr)
		}

		if err := os.WriteFile(filepath.Join(outsideDir, "read.txt"), payload, 0o600); err != nil {
			t.Fatal(err)
		}
		resRead := map[string]any{
			"output_artifacts": []any{
				map[string]any{"path": "dist/read.txt", "sha256": "sha256:" + goodHex},
			},
		}
		if _, err := verifyRunArtifacts(contract.Operation{Result: &resRead}, []string{"dist/read.txt"}, baseDir, false); err == nil || !strings.Contains(err.Error(), "SW_RUN_ARTIFACT_UNDECLARED") {
			t.Fatalf("symlinked parent read must fail closed with SW_RUN_ARTIFACT_UNDECLARED, got %v", err)
		}
	})

	t.Run("materializes 0-byte artifact from empty content_base64 without pre-existing local file", func(t *testing.T) {
		baseDir := t.TempDir()
		const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		resEmpty := map[string]any{
			"output_artifacts": []any{
				map[string]any{
					"path":           "dist/empty.flag",
					"sha256":         "sha256:" + emptySHA256,
					"content_base64": "",
				},
			},
		}
		verified, err := verifyRunArtifacts(contract.Operation{Result: &resEmpty}, []string{"dist/empty.flag"}, baseDir, false)
		if err != nil || len(verified) != 1 || verified[0] != "dist/empty.flag" {
			t.Fatalf("0-byte content_base64 materialization failed: verified=%v err=%v", verified, err)
		}
		info, statErr := os.Lstat(filepath.Join(baseDir, "dist", "empty.flag"))
		if statErr != nil || !info.Mode().IsRegular() || info.Size() != 0 {
			t.Fatalf("expected 0-byte regular file on disk, info=%v err=%v", info, statErr)
		}
	})
}

func TestW2R6RepeatedContextFlagParity(t *testing.T) {
	t.Setenv("SOMEWHERE_CONTEXT", "")
	t.Setenv("SOMEWHERE_CONTEXT", "")

	projDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(projDir, "somewhere.toml"), []byte("[workspace]\nname = \"rep-ctx\"\n[requires]\ndestinations = [\"api.example.com\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	f := startTwelveVerbFakeDaemon(t)
	f.views["providers"] = []map[string]any{
		{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok", "primary": true, "economics": map[string]any{"billing_model": "local_free"}}},
	}

	cliArgs := []string{"--context", "alpha", "--context", "beta", "up", "--dir", projDir}
	origArgs := os.Args
	os.Args = append([]string{"forge"}, cliArgs...)
	t.Cleanup(func() { os.Args = origArgs })

	cmd := NewRootCommand(Dependencies{
		DaemonSocket:      f.socket,
		IntentDir:         f.intentsDir,
		MountRegistry:     true,
		RegistryCachePath: filepath.Join(t.TempDir(), "registry.json"),
	})
	cmd.SetArgs(cliArgs)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("up with repeated --context failed: %v", err)
	}

	f.mu.Lock()
	regHeaders := append([]string(nil), f.registryHeaders...)
	allHeaders := append([]string(nil), f.allCtxHeaders...)
	f.mu.Unlock()

	if len(regHeaders) == 0 {
		t.Fatal("expected registry discovery headers")
	}
	for _, h := range regHeaders {
		if h != "beta" {
			t.Fatalf("registry discovery must match last --context 'beta', got %v", regHeaders)
		}
	}
	for _, h := range allHeaders {
		if h != "beta" {
			t.Fatalf("every HTTP X-Sw-Context header must be 'beta', got %v", allHeaders)
		}
	}
	trustMap, _ := f.submitted[0].Arguments["trust"].(map[string]any)
	if trustMap["context"] != "beta" {
		t.Fatalf("PlanTrust.Context = %v, want 'beta'", trustMap["context"])
	}
}
