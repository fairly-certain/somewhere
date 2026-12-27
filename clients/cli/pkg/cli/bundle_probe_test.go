package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
)

// fakeBundleHelloScript returns an executable POSIX shell script that consumes one
// JSON-RPC hello frame on stdin and replies with the manifest's exact RFC 8785 digest,
// protocol version, provider metadata, and capabilities.
func fakeBundleHelloScript(t *testing.T, manifestBytes []byte, comment string) string {
	t.Helper()
	digest, err := kernel.DigestOf(json.RawMessage(manifestBytes))
	if err != nil {
		t.Fatalf("digest manifest: %v", err)
	}
	return fakeBundleHelloScriptWithDigest(t, manifestBytes, string(digest), comment, "")
}

func fakeBundleHelloScriptWithDigest(t *testing.T, manifestBytes []byte, replyDigest, comment, envDumpPath string) string {
	t.Helper()
	var m struct {
		HostProtocol *struct {
			Min int `json:"min"`
			Max int `json:"max"`
		} `json:"host_protocol"`
		Provider *struct {
			Kind  string   `json:"kind"`
			Verbs []string `json:"verbs"`
		} `json:"provider"`
		Provides []struct {
			Capability string `json:"capability"`
		} `json:"provides"`
	}
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	proto := 1
	if m.Provider != nil {
		proto = 2
	} else if m.HostProtocol != nil && m.HostProtocol.Max > 0 {
		proto = m.HostProtocol.Max
	}
	caps := []string{}
	for _, p := range m.Provides {
		caps = append(caps, p.Capability)
	}
	slices.Sort(caps)
	result := map[string]any{
		"protocol":     proto,
		"bundle":       replyDigest,
		"capabilities": caps,
	}
	if m.Provider != nil {
		prov := map[string]any{"kind": m.Provider.Kind}
		if len(m.Provider.Verbs) > 0 {
			prov["verbs"] = m.Provider.Verbs
		}
		result["provider"] = prov
	}
	resp, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"result":  result,
	})
	if err != nil {
		t.Fatalf("marshal hello response: %v", err)
	}
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	if comment != "" {
		b.WriteString("# " + strings.ReplaceAll(comment, "\n", " ") + "\n")
	}
	if envDumpPath != "" {
		b.WriteString("if [ -n \"${MODAL_BRIDGE_BASE:-}\" ] || [ -n \"${SW_HOST_SECRET_TOKEN:-}\" ]; then echo 'host env leaked' >&2; exit 99; fi\n")
	}
	b.WriteString("IFS= read -r _req\n")
	b.WriteString("printf '%s\\n' '" + strings.ReplaceAll(string(resp), "'", "'\\''") + "'\n")
	return b.String()
}

func TestPreFlipHelloGateRejectsMutatedDigestAndPreservesCurrent(t *testing.T) {
	home := t.TempDir()
	stateDir := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SW_STATE_DIR", stateDir)
	t.Setenv("MODAL_BRIDGE_BASE", "https://secret-host-override.modal.run")
	t.Setenv("SW_HOST_SECRET_TOKEN", "do-not-leak-me")

	// Install valid generation v1 first. (The script exits 99 if host env vars leak into hello.)
	v1Manifest := []byte(`{"bundle":"sw-kind-gate","version":"1.0.0","provider":{"kind":"gate"}}`)
	v1Dir := t.TempDir()
	v1Exe := fakeBundleHelloScriptWithDigest(t, v1Manifest, mustManifestDigest(t, v1Manifest), "v1", "check-clean-env")
	v1ExePath := filepath.Join(v1Dir, "sw-kind-gate")
	for name, body := range map[string]string{
		"manifest.json": string(v1Manifest),
		"schemas.json":  `{}`,
		"sw-kind-gate":  v1Exe,
	} {
		mode := os.FileMode(0o600)
		if name == "sw-kind-gate" {
			mode = 0o700
		}
		if err := os.WriteFile(filepath.Join(v1Dir, name), []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := installBuiltProviderBundle(bytes.NewBuffer(nil), &globalOptions{}, v1Dir, v1ExePath, v1Dir, "", false); err != nil {
		t.Fatalf("install valid v1 failed: %v", err)
	}

	bundleRoot := filepath.Join(stateDir, "bundles", "sw-kind-gate")
	ptrBefore, err := os.ReadFile(filepath.Join(bundleRoot, ".current"))
	if err != nil {
		t.Fatalf("read .current after v1: %v", err)
	}

	// Attempt to install v2 whose hello response lies about the manifest digest.
	v2Manifest := []byte(`{"bundle":"sw-kind-gate","version":"2.0.0","provider":{"kind":"gate"}}`)
	v2Dir := t.TempDir()
	mutatedDigest := "sha256:" + strings.Repeat("f", 64)
	v2Exe := fakeBundleHelloScriptWithDigest(t, v2Manifest, mutatedDigest, "v2-mutated", "")
	v2ExePath := filepath.Join(v2Dir, "sw-kind-gate")
	for name, body := range map[string]string{
		"manifest.json": string(v2Manifest),
		"schemas.json":  `{}`,
		"sw-kind-gate":  v2Exe,
	} {
		mode := os.FileMode(0o600)
		if name == "sw-kind-gate" {
			mode = 0o700
		}
		if err := os.WriteFile(filepath.Join(v2Dir, name), []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	err = installBuiltProviderBundle(bytes.NewBuffer(nil), &globalOptions{}, v2Dir, v2ExePath, v2Dir, "", false)
	if err == nil || !strings.Contains(err.Error(), "SW_EXTENSION_HELLO") {
		t.Fatalf("expected SW_EXTENSION_HELLO for mutated digest, got %v", err)
	}

	// .current MUST stay on v1 and no .*.tmp staging directory may remain.
	ptrAfter, err := os.ReadFile(filepath.Join(bundleRoot, ".current"))
	if err != nil {
		t.Fatalf("read .current after rejected v2: %v", err)
	}
	if string(ptrAfter) != string(ptrBefore) {
		t.Fatalf(".current moved on failed hello gate: before=%q after=%q", ptrBefore, ptrAfter)
	}
	entries, err := os.ReadDir(bundleRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("staging directory %s was not cleaned up after hello failure", entry.Name())
		}
	}
}

func TestConformanceVerifierRejectsBadReportsAndNeverRecordsInInstallJSON(t *testing.T) {
	manifest := []byte(`{"bundle":"sw-kind-conf","version":"1.0.0","provider":{"kind":"conf"}}`)
	exeBody := fakeBundleHelloScript(t, manifest, "conf-v1")
	exeSum := sha256.Sum256([]byte(exeBody))
	exeSHA := hex.EncodeToString(exeSum[:])
	manifestDig := mustManifestDigest(t, manifest)
	genDig, err := computeBundleGeneration(manifestDig, exeSHA)
	if err != nil {
		t.Fatal(err)
	}

	badReports := map[string]string{
		"invalid json": `{not json`,
		"passed false": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"passed": false, "counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
		}),
		"failed nonzero": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"counts": map[string]any{"passed": 2, "failed": 1, "skipped": 0},
		}),
		"skipped nonzero": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"counts": map[string]any{"passed": 2, "failed": 0, "skipped": 1},
		}),
		"incomplete missing counts": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"passed": true,
		}),
		"zero passed": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"counts": map[string]any{"passed": 0, "failed": 0, "skipped": 0},
		}),
		"failing line part": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
			"lines": []map[string]any{
				{"line": "inventory", "parts": []map[string]any{{"part": "list", "outcome": "fail"}}},
			},
		}),
		"skipped line part": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
			"lines": []map[string]any{
				{"line": "inventory", "parts": []map[string]any{{"part": "list", "outcome": "skip"}}},
			},
		}),
		"failing check entry": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"passed": true,
			"counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
			"checks": []map[string]any{{"name": "boot", "passed": false}},
		}),
		"wrong exe sha": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": strings.Repeat("a", 64),
			"counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
		}),
		"wrong generation": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": "sha256:" + strings.Repeat("b", 64), "executable_sha256": exeSHA,
			"counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
		}),
		"summary only no concrete checks": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"passed": true, "counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
		}),
		"empty lines array": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"passed": true, "counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
			"lines": []map[string]any{},
		}),
		"empty parts array": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"passed": true, "counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
			"lines": []map[string]any{{"line": "inventory", "parts": []map[string]any{}}},
		}),
		"mismatched tallied passed count": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"passed": true, "counts": map[string]any{"passed": 2, "failed": 0, "skipped": 0},
			"lines": []map[string]any{
				{"line": "inventory", "parts": []map[string]any{{"part": "list", "outcome": "pass"}}},
			},
		}),
		"failing results entry": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"passed": true, "counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
			"results": []map[string]any{{"name": "probe", "result": "fail"}},
		}),
		"conflicting passed true status fail": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"passed": true, "counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
			"checks": []map[string]any{{"name": "boot", "passed": true, "status": "fail"}},
		}),
		"conflicting status pass result fail": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"passed": true, "counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
			"results": []map[string]any{{"name": "boot", "status": "pass", "result": "fail"}},
		}),
		"object-valued checks map": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"passed": true, "counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
			"checks": map[string]any{"a": "pass"},
		}),
		"object-valued results map": mustJSON(t, map[string]any{
			"bundle": "sw-kind-conf", "generation": genDig, "executable_sha256": exeSHA,
			"passed": true, "counts": map[string]any{"passed": 1, "failed": 0, "skipped": 0},
			"results": map[string]any{"a": true},
		}),
	}

	for name, body := range badReports {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			stateDir := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("SW_STATE_DIR", stateDir)

			work := t.TempDir()
			bundleDir := filepath.Join(work, "bundle")
			confDir := filepath.Join(work, "sw-conform")
			if err := os.MkdirAll(bundleDir, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(confDir, 0o750); err != nil {
				t.Fatal(err)
			}
			exePath := filepath.Join(bundleDir, "sw-kind-conf")
			if err := os.WriteFile(filepath.Join(bundleDir, "manifest.json"), manifest, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bundleDir, "schemas.json"), []byte(`{}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(exePath, []byte(exeBody), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(confDir, "report.json"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}

			var out bytes.Buffer
			if err := installBuiltProviderBundle(&out, &globalOptions{}, work, exePath, bundleDir, "", false); err != nil {
				t.Fatalf("install should succeed without recording bad conformance: %v", err)
			}
			active, ok := resolveActiveBundleDir(filepath.Join(stateDir, "bundles", "sw-kind-conf"))
			if !ok {
				t.Fatal("expected active bundle dir")
			}
			rawInstall, err := os.ReadFile(filepath.Join(active, "install.json"))
			if err != nil {
				t.Fatal(err)
			}
			var rec map[string]any
			if err := json.Unmarshal(rawInstall, &rec); err != nil {
				t.Fatal(err)
			}
			if _, recorded := rec["conformance"]; recorded {
				t.Fatalf("bad report %q was recorded in install.json: %s", name, rawInstall)
			}
			if _, err := os.Stat(filepath.Join(active, conformanceFile)); !os.IsNotExist(err) {
				t.Fatalf("bad report %q was copied as conformance.json", name)
			}
		})
	}

	// Passing sw-conform report IS recorded.
	t.Run("valid sw-conform report is recorded", func(t *testing.T) {
		home := t.TempDir()
		stateDir := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("SW_STATE_DIR", stateDir)

		work := t.TempDir()
		bundleDir := filepath.Join(work, "bundle")
		confDir := filepath.Join(work, "sw-conform")
		if err := os.MkdirAll(bundleDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(confDir, 0o750); err != nil {
			t.Fatal(err)
		}
		exePath := filepath.Join(bundleDir, "sw-kind-conf")
		if err := os.WriteFile(filepath.Join(bundleDir, "manifest.json"), manifest, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bundleDir, "schemas.json"), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(exePath, []byte(exeBody), 0o700); err != nil {
			t.Fatal(err)
		}
		goodReport := mustJSON(t, map[string]any{
			"bundle":            "sw-kind-conf",
			"generation":        genDig,
			"executable_sha256": exeSHA,
			"passed":            true,
			"counts":            map[string]any{"lines": 1, "parts": 2, "passed": 1, "failed": 0, "skipped": 0, "not_declared": 1},
			"lines": []map[string]any{
				{
					"line": "inventory",
					"parts": []map[string]any{
						{"part": "list", "outcome": "pass"},
						{"part": "extra", "outcome": "not declared"},
					},
				},
			},
		})
		if err := os.WriteFile(filepath.Join(confDir, "report.json"), []byte(goodReport), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := installBuiltProviderBundle(bytes.NewBuffer(nil), &globalOptions{}, work, exePath, bundleDir, "", false); err != nil {
			t.Fatalf("install with valid report failed: %v", err)
		}
		active, ok := resolveActiveBundleDir(filepath.Join(stateDir, "bundles", "sw-kind-conf"))
		if !ok {
			t.Fatal("expected active bundle dir")
		}
		rawInstall, err := os.ReadFile(filepath.Join(active, "install.json"))
		if err != nil {
			t.Fatal(err)
		}
		var rec map[string]any
		if err := json.Unmarshal(rawInstall, &rec); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(goodReport))
		want := "sha256:" + hex.EncodeToString(sum[:])
		if rec["conformance"] != want {
			t.Fatalf("install.json conformance = %v, want %s", rec["conformance"], want)
		}
	})
}

func TestVerifyBundleHelloUsesCleanEnvFlag(t *testing.T) {
	manifest := []byte(`{"bundle":"sw-kind-env","version":"1.0.0","provider":{"kind":"env"}}`)
	digest := mustManifestDigest(t, manifest)
	var seen runner.Command
	fake := &captureHelloRunner{
		fn: func(cmd runner.Command) (runner.Result, error) {
			seen = cmd
			resp := mustJSON(t, map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"result":  map[string]any{"protocol": 2, "bundle": digest, "capabilities": []string{}, "provider": map[string]any{"kind": "env"}},
			})
			return runner.Result{Stdout: []byte(resp + "\n")}, nil
		},
	}
	if err := updater.VerifyBundleHello(context.Background(), fake, "/fake/bin", manifest, digest); err != nil {
		t.Fatalf("VerifyBundleHello: %v", err)
	}
	if !seen.CleanEnv {
		t.Fatal("VerifyBundleHello must set CleanEnv=true")
	}
	if len(seen.Env) != 1 || seen.Env["PATH"] != "/usr/bin:/bin" {
		t.Fatalf("VerifyBundleHello env = %v, want only PATH=/usr/bin:/bin", seen.Env)
	}
}

func TestCommitBundleRefusesQuarantinedAndPostHelloMutation(t *testing.T) {
	manifest := []byte(`{"bundle":"sw-kind-q","version":"1.0.0","provider":{"kind":"q"}}`)
	exe := []byte(fakeBundleHelloScript(t, manifest, "q-v1"))
	exeSum := sha256.Sum256(exe)
	exeSHA := hex.EncodeToString(exeSum[:])
	manifestDig := mustManifestDigest(t, manifest)
	genDig, err := computeBundleGeneration(manifestDig, exeSHA)
	if err != nil {
		t.Fatal(err)
	}
	genHex := strings.TrimPrefix(genDig, "sha256:")
	files := map[string]bundleFileSpec{
		"manifest.json": {data: manifest, mode: 0o600},
		"schemas.json":  {data: []byte(`{}`), mode: 0o600},
		"install.json":  {data: []byte(mustJSON(t, map[string]any{"executable": "sw-kind-q", "executable_sha256": exeSHA, "trust": "trusted"})), mode: 0o600},
		"sw-kind-q":     {data: exe, mode: 0o700},
	}

	t.Run("quarantined generation refused", func(t *testing.T) {
		bundleDir := filepath.Join(t.TempDir(), "sw-kind-q")
		if err := os.MkdirAll(bundleDir, 0o750); err != nil {
			t.Fatal(err)
		}
		q := mustJSON(t, []map[string]any{{
			"generation":     genDig,
			"reason":         "crash-loop",
			"detail":         "exited 137",
			"quarantined_at": "2026-12-27T14:00:00Z",
			"crashes":        3,
		}})
		if err := os.WriteFile(filepath.Join(bundleDir, updater.BundleQuarantineFile), []byte(q), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := commitContentAddressedBundleWithSigners(context.Background(), "", bundleDir, "sw-kind-q", genDig, "sw-kind-q", files, true)
		if err == nil || !strings.Contains(err.Error(), "SW_BUNDLE_QUARANTINED") {
			t.Fatalf("expected SW_BUNDLE_QUARANTINED, got %v", err)
		}
	})

	t.Run("corrupt quarantine fails closed", func(t *testing.T) {
		bundleDir := filepath.Join(t.TempDir(), "sw-kind-q")
		if err := os.MkdirAll(bundleDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bundleDir, updater.BundleQuarantineFile), []byte(`{corrupt`), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := commitContentAddressedBundleWithSigners(context.Background(), "", bundleDir, "sw-kind-q", genDig, "sw-kind-q", files, true)
		if err == nil || !strings.Contains(err.Error(), "SW_BUNDLE_QUARANTINED") {
			t.Fatalf("expected SW_BUNDLE_QUARANTINED on corrupt file, got %v", err)
		}
	})

	t.Run("symlink quarantine fails closed", func(t *testing.T) {
		root := t.TempDir()
		bundleDir := filepath.Join(root, "sw-kind-q")
		if err := os.MkdirAll(bundleDir, 0o750); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(root, "outside.json")
		if err := os.WriteFile(outside, []byte(`[]`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(bundleDir, updater.BundleQuarantineFile)); err != nil {
			t.Fatal(err)
		}
		_, err := commitContentAddressedBundleWithSigners(context.Background(), "", bundleDir, "sw-kind-q", genDig, "sw-kind-q", files, true)
		if err == nil || !strings.Contains(err.Error(), "SW_BUNDLE_QUARANTINED") {
			t.Fatalf("expected SW_BUNDLE_QUARANTINED on symlink, got %v", err)
		}
	})

	t.Run("post-hello mutation aborts before current moves", func(t *testing.T) {
		bundleDir := filepath.Join(t.TempDir(), "sw-kind-q")
		prevRunner := bundleHelloRunner
		bundleHelloRunner = &captureHelloRunner{
			fn: func(cmd runner.Command) (runner.Result, error) {
				targetExe := cmd.Args[len(cmd.Args)-1]
				if cmd.Name != "/usr/bin/sandbox-exec" && !strings.Contains(cmd.Name, "bwrap") {
					targetExe = cmd.Name
				}
				stagedSchemas := filepath.Join(filepath.Dir(targetExe), "schemas.json")
				if chErr := os.Chmod(stagedSchemas, 0o600); chErr != nil {
					t.Fatalf("chmod staged schemas: %v", chErr)
				}
				if wrErr := os.WriteFile(stagedSchemas, []byte(`{"tampered":true}`), 0o600); wrErr != nil {
					t.Fatalf("tamper staged schemas: %v", wrErr)
				}
				resp := mustJSON(t, map[string]any{
					"jsonrpc": "2.0",
					"id":      1,
					"result":  map[string]any{"protocol": 2, "bundle": manifestDig, "provider": map[string]any{"kind": "q"}},
				})
				return runner.Result{Stdout: []byte(resp + "\n")}, nil
			},
		}
		defer func() { bundleHelloRunner = prevRunner }()

		_, err := commitContentAddressedBundleWithSigners(context.Background(), "", bundleDir, "sw-kind-q", genDig, "sw-kind-q", files, true)
		if err == nil || !strings.Contains(err.Error(), "SW_EXTENSION_HELLO") {
			t.Fatalf("expected SW_EXTENSION_HELLO on post-hello tamper, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(bundleDir, ".current")); !os.IsNotExist(statErr) {
			t.Fatalf(".current must not exist after post-hello tamper, stat err=%v", statErr)
		}
		if _, statErr := os.Stat(filepath.Join(bundleDir, genHex)); !os.IsNotExist(statErr) {
			t.Fatalf("tampered generation dir %s must not be committed", genHex)
		}
	})
}

type captureHelloRunner struct {
	fn func(runner.Command) (runner.Result, error)
}

func (c *captureHelloRunner) Run(_ context.Context, cmd runner.Command) (runner.Result, error) {
	return c.fn(cmd)
}

func (c *captureHelloRunner) Replace(runner.Command) error { return nil }

func mustManifestDigest(t *testing.T, raw []byte) string {
	t.Helper()
	d, err := kernel.DigestOf(json.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	return string(d)
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
