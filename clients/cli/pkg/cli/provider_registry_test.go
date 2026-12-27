package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

type testBundleFixture struct {
	bundleID         string
	version          string
	exeName          string
	manifestJSON     []byte
	schemasJSON      []byte
	exeBytes         []byte
	exeSHA256        string
	manifestDigest   string
	schemasDigest    string
	generation       string
	bundleSig        []byte
	conformanceJSON  []byte
	conformanceSig   []byte
	conformanceDig   string
	platformManifest []byte
	platformDigest   string
	indexJSON        []byte
}

func sha256Prefixed(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func sha256RawHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func makeSignedBundleFixture(t *testing.T, keysDir, keyName, bundleID, version, exeBody string, withConformance bool) testBundleFixture {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}

	manifestObj := map[string]any{
		"bundle":  bundleID,
		"version": version,
		"host":    "subprocess",
	}
	manifestBytes, err := json.Marshal(manifestObj)
	if err != nil {
		t.Fatal(err)
	}
	schemasBytes := []byte(`{"type":"object"}`)
	exeBytes := []byte(fakeBundleHelloScript(t, manifestBytes, exeBody))
	exeSHA := sha256RawHex(exeBytes)

	manifestDig, err := kernel.DigestOf(json.RawMessage(manifestBytes))
	if err != nil {
		t.Fatal(err)
	}
	schemasDig, err := kernel.DigestOf(json.RawMessage(schemasBytes))
	if err != nil {
		t.Fatal(err)
	}
	genDig, err := computeBundleGeneration(string(manifestDig), exeSHA)
	if err != nil {
		t.Fatal(err)
	}

	stmt, err := bundleStatement(manifestBytes, schemasBytes, exeSHA)
	if err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	stmtPath := filepath.Join(work, "stmt.json")
	if err := os.WriteFile(stmtPath, stmt, 0o600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(keysDir, keyName)
	keygen(t, work, "-q", "-Y", "sign", "-f", keyPath, "-n", bundleNamespace, stmtPath)
	bundleSig, err := os.ReadFile(stmtPath + ".sig")
	if err != nil {
		t.Fatal(err)
	}

	var confJSON, confSig []byte
	var confDig string
	if withConformance {
		confObj := map[string]any{
			"generation":        genDig,
			"executable_sha256": exeSHA,
			"counts":            map[string]any{"passed": 5, "failed": 0, "skipped": 0},
			"lines": []map[string]any{
				{
					"line": "core",
					"parts": []map[string]any{
						{"part": "hello", "outcome": "pass"},
						{"part": "manifest", "outcome": "pass"},
						{"part": "schemas", "outcome": "pass"},
						{"part": "capabilities", "outcome": "pass"},
						{"part": "health", "outcome": "pass"},
					},
				},
			},
		}
		confJSON, err = json.Marshal(confObj)
		if err != nil {
			t.Fatal(err)
		}
		confDig = sha256Prefixed(confJSON)
		confPath := filepath.Join(work, "conformance.json")
		if err := os.WriteFile(confPath, confJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		keygen(t, work, "-q", "-Y", "sign", "-f", keyPath, "-n", conformanceNamespace, confPath)
		confSig, err = os.ReadFile(confPath + ".sig")
		if err != nil {
			t.Fatal(err)
		}
	}

	layers := []map[string]any{
		{"digest": sha256Prefixed(manifestBytes), "annotations": map[string]string{"org.opencontainers.image.title": "manifest.json"}},
		{"digest": sha256Prefixed(schemasBytes), "annotations": map[string]string{"org.opencontainers.image.title": "schemas.json"}},
		{"digest": sha256Prefixed(exeBytes), "annotations": map[string]string{"org.opencontainers.image.title": bundleID, "dev.fairlycertain.somewhere.bundle.executable": "true"}},
		{"digest": sha256Prefixed(bundleSig), "annotations": map[string]string{"org.opencontainers.image.title": bundleSignature}},
	}
	if withConformance {
		layers = append(layers,
			map[string]any{"digest": sha256Prefixed(confJSON), "annotations": map[string]string{"org.opencontainers.image.title": conformanceFile}},
			map[string]any{"digest": sha256Prefixed(confSig), "annotations": map[string]string{"org.opencontainers.image.title": bundleConformanceSig}},
		)
	}
	platformManifest, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"layers":        layers,
	})
	if err != nil {
		t.Fatal(err)
	}
	platDigest := sha256Prefixed(platformManifest)
	indexJSON, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []map[string]any{
			{"digest": "sha256:" + strings.Repeat("0", 64), "platform": map[string]string{"os": "other", "architecture": "other"}},
			{"digest": platDigest, "platform": map[string]string{"os": runtime.GOOS, "architecture": runtime.GOARCH}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	return testBundleFixture{
		bundleID:         bundleID,
		version:          version,
		exeName:          bundleID,
		manifestJSON:     manifestBytes,
		schemasJSON:      schemasBytes,
		exeBytes:         exeBytes,
		exeSHA256:        exeSHA,
		manifestDigest:   string(manifestDig),
		schemasDigest:    string(schemasDig),
		generation:       genDig,
		bundleSig:        bundleSig,
		conformanceJSON:  confJSON,
		conformanceSig:   confSig,
		conformanceDig:   confDig,
		platformManifest: platformManifest,
		platformDigest:   platDigest,
		indexJSON:        indexJSON,
	}
}

type mockRegistryServer struct {
	srv      *httptest.Server
	baseURL  string
	fixtures map[string]testBundleFixture // tag -> fixture
	blobs    map[string][]byte
	tamper   bool
}

func startMockRegistryServer(t *testing.T, v1, v2 testBundleFixture) *mockRegistryServer {
	t.Helper()
	m := &mockRegistryServer{
		fixtures: map[string]testBundleFixture{
			v1.version: v1,
			v2.version: v2,
			"latest":   v2,
		},
		blobs: map[string][]byte{},
	}
	for _, f := range []testBundleFixture{v1, v2} {
		m.blobs[sha256Prefixed(f.manifestJSON)] = f.manifestJSON
		m.blobs[sha256Prefixed(f.schemasJSON)] = f.schemasJSON
		m.blobs[sha256Prefixed(f.exeBytes)] = f.exeBytes
		m.blobs[sha256Prefixed(f.bundleSig)] = f.bundleSig
		if len(f.conformanceJSON) > 0 {
			m.blobs[sha256Prefixed(f.conformanceJSON)] = f.conformanceJSON
		}
		if len(f.conformanceSig) > 0 {
			m.blobs[sha256Prefixed(f.conformanceSig)] = f.conformanceSig
		}
	}

	m.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/_catalog":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"repositories": []string{"forge/bundles/" + v1.bundleID},
			})
		case r.URL.Path == "/v2/forge/bundles/"+v1.bundleID+"/tags/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "forge/bundles/" + v1.bundleID,
				"tags": []string{v1.version, v2.version},
			})
		case strings.HasPrefix(r.URL.Path, "/v2/forge/bundles/"+v1.bundleID+"/manifests/"):
			ref := strings.TrimPrefix(r.URL.Path, "/v2/forge/bundles/"+v1.bundleID+"/manifests/")
			if ref == "tampered" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"layers": []map[string]any{
						{"digest": sha256Prefixed(v2.manifestJSON), "annotations": map[string]string{"org.opencontainers.image.title": "manifest.json"}},
						{"digest": sha256Prefixed(v2.schemasJSON), "annotations": map[string]string{"org.opencontainers.image.title": "schemas.json"}},
						{"digest": sha256Prefixed([]byte("expected-bytes")), "annotations": map[string]string{"org.opencontainers.image.title": v2.exeName, "dev.fairlycertain.somewhere.bundle.executable": "true"}},
					},
				})
				return
			}
			for _, f := range m.fixtures {
				if ref == f.platformDigest {
					_, _ = w.Write(f.platformManifest)
					return
				}
			}
			if f, ok := m.fixtures[ref]; ok {
				_, _ = w.Write(f.indexJSON)
				return
			}
			http.NotFound(w, r)
		case strings.HasPrefix(r.URL.Path, "/v2/forge/bundles/"+v1.bundleID+"/blobs/"):
			digest := strings.TrimPrefix(r.URL.Path, "/v2/forge/bundles/"+v1.bundleID+"/blobs/")
			if m.tamper || digest == sha256Prefixed([]byte("expected-bytes")) {
				_, _ = w.Write([]byte("tampered-payload-bytes"))
				return
			}
			data, ok := m.blobs[digest]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(data)
		case r.URL.Path == "/mirror/index.json":
			plat := hostPlatform()
			blobURL := func(b []byte) string {
				return m.baseURL + "/v2/forge/bundles/" + v1.bundleID + "/blobs/" + sha256Prefixed(b)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bundles": []map[string]any{
					{
						"bundle":          v2.bundleID,
						"version":         v2.version,
						"platform":        plat,
						"executable_name": v2.exeName,
						"manifest":        map[string]string{"url": blobURL(v2.manifestJSON), "digest": sha256Prefixed(v2.manifestJSON)},
						"schemas":         map[string]string{"url": blobURL(v2.schemasJSON), "digest": sha256Prefixed(v2.schemasJSON)},
						"executable":      map[string]string{"url": blobURL(v2.exeBytes), "digest": sha256Prefixed(v2.exeBytes)},
						"bundle_sig":      map[string]string{"url": blobURL(v2.bundleSig), "digest": sha256Prefixed(v2.bundleSig)},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	m.baseURL = m.srv.URL
	t.Cleanup(m.srv.Close)

	origClient := bundleRegistryHTTPClient
	bundleRegistryHTTPClient = m.srv.Client()
	t.Cleanup(func() { bundleRegistryHTTPClient = origClient })
	return m
}

func runProviderCLI(t *testing.T, cfgPath, socket, intents string, args ...string) (string, error) {
	t.Helper()
	var out, errBuf bytes.Buffer
	root := NewRootCommand(Dependencies{
		In:           nilReader{},
		Out:          &out,
		ErrOut:       &errBuf,
		DaemonSocket: socket,
		StateDir:     filepath.Dir(socket),
		IntentDir:    intents,
	})
	fullArgs := append([]string{"--config", cfgPath}, args...)
	root.SetArgs(fullArgs)
	err := root.Execute()
	return out.String(), err
}

func TestProviderRegistrySearchOutdatedUpdatePromoteRollbackAndLock(t *testing.T) {
	keysDir := t.TempDir()
	keygen(t, keysDir, "-q", "-t", "ed25519", "-N", "", "-C", "release", "-f", "release")

	v1 := makeSignedBundleFixture(t, keysDir, "release", "forge-doctor", "0.1.0", "#!/bin/sh\necho v1\n", true)
	v2 := makeSignedBundleFixture(t, keysDir, "release", "forge-doctor", "0.2.0", "#!/bin/sh\necho v2\n", true)
	v2NoConf := makeSignedBundleFixture(t, keysDir, "release", "forge-doctor", "0.2.1", "#!/bin/sh\necho v2.1\n", false)
	regSrv := startMockRegistryServer(t, v1, v2)
	regSrv.fixtures[v2NoConf.version] = v2NoConf
	regSrv.blobs[sha256Prefixed(v2NoConf.manifestJSON)] = v2NoConf.manifestJSON
	regSrv.blobs[sha256Prefixed(v2NoConf.schemasJSON)] = v2NoConf.schemasJSON
	regSrv.blobs[sha256Prefixed(v2NoConf.exeBytes)] = v2NoConf.exeBytes
	regSrv.blobs[sha256Prefixed(v2NoConf.bundleSig)] = v2NoConf.bundleSig

	cfgDir := t.TempDir()
	localRegDir := filepath.Join(cfgDir, "local-reg")
	localBundleDir := filepath.Join(localRegDir, "local-plugin")
	if err := os.MkdirAll(localBundleDir, 0o750); err != nil {
		t.Fatal(err)
	}
	vLocal := makeSignedBundleFixture(t, keysDir, "release", "local-plugin", "0.5.0", "#!/bin/sh\necho local\n", false)
	if err := os.WriteFile(filepath.Join(localBundleDir, "manifest.json"), vLocal.manifestJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localBundleDir, "schemas.json"), vLocal.schemasJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localBundleDir, vLocal.exeName), vLocal.exeBytes, 0o700); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(cfgDir, "forge.yaml")
	forgeYAML := fmt.Sprintf(`fleet:
  local_name: dev
bundle_registries:
  oci-main:
    kind: oci
    url: %s/v2
    trusted_signers:
      - release@example.com
  https-mirror:
    kind: https
    url: %s/mirror
  local-dir:
    kind: local
    url: file://%s
bundles:
  forge-doctor:
    registry: oci-main
    reference: forge/bundles/forge-doctor:0.1.0
    version: "0.1.0"
    trust: trusted
`, regSrv.baseURL, regSrv.baseURL, filepath.ToSlash(localRegDir))
	if err := os.WriteFile(cfgPath, []byte(forgeYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Register signer in bundle-signers.
	opts := &globalOptions{configPath: cfgPath}
	if err := signerAdd(io.Discard, opts, "release@example.com", filepath.Join(keysDir, "release.pub")); err != nil {
		t.Fatal(err)
	}

	// 1. Search across OCI, HTTPS mirror, and local file:// without gh/docker CLI.
	searchOut, err := runProviderCLI(t, cfgPath, filepath.Join(cfgDir, "missing.sock"), t.TempDir(), "provider", "search", "doctor", "-o", "json")
	if err != nil {
		t.Fatalf("provider search: %v", err)
	}
	var hits []bundleSearchHit
	if err := json.Unmarshal([]byte(searchOut), &hits); err != nil {
		t.Fatalf("decode search hits: %v\n%s", err, searchOut)
	}
	if len(hits) < 3 {
		t.Fatalf("expected hits from oci and mirror, got %+v", hits)
	}

	localSearchOut, err := runProviderCLI(t, cfgPath, filepath.Join(cfgDir, "missing.sock"), t.TempDir(), "provider", "search", "local-plugin", "--registry", "local-dir", "-o", "json")
	if err != nil {
		t.Fatalf("provider search local: %v", err)
	}
	if !strings.Contains(localSearchOut, `"local-plugin"`) || !strings.Contains(localSearchOut, `"0.5.0"`) {
		t.Fatalf("local search output = %s", localSearchOut)
	}

	// 2. Offline update installs v0.1.0 and writes bundles.lock.
	missingSock := filepath.Join(cfgDir, "missing.sock")
	out, err := runProviderCLI(t, cfgPath, missingSock, t.TempDir(), "provider", "update", "forge-doctor", "--offline", "--yes", "-o", "json")
	if err != nil {
		t.Fatalf("provider update v1: %v", err)
	}
	var res1 moduleUpgradeResult
	if err := json.Unmarshal([]byte(out), &res1); err != nil {
		t.Fatalf("decode v1 result: %v\n%s", err, out)
	}
	if res1.Version != "0.1.0" || res1.ToGeneration != v1.generation {
		t.Fatalf("res1 = %+v, want version 0.1.0 gen %s", res1, v1.generation)
	}
	lockPath := config.BundlesLockPathBeside(cfgPath)
	lock1, err := config.ReadBundlesLock(lockPath)
	if err != nil {
		t.Fatalf("read bundles.lock after v1: %v", err)
	}
	if lock1.Bundles["forge-doctor"].BundleGeneration != v1.generation || lock1.Bundles["forge-doctor"].Signer != "release@example.com" {
		t.Fatalf("lock1 = %+v", lock1.Bundles["forge-doctor"])
	}

	// 3. Outdated detects v0.2.0 available on oci-main when config does not pin 0.1.0.
	forgeYAMLUnpinned := strings.ReplaceAll(forgeYAML, "    version: \"0.1.0\"\n", "")
	if err := os.WriteFile(cfgPath, []byte(forgeYAMLUnpinned), 0o600); err != nil {
		t.Fatal(err)
	}
	outdatedOut, err := runProviderCLI(t, cfgPath, missingSock, t.TempDir(), "provider", "outdated", "-o", "json")
	if err != nil {
		t.Fatalf("provider outdated: %v", err)
	}
	var outdated []bundleOutdatedEntry
	if err := json.Unmarshal([]byte(outdatedOut), &outdated); err != nil {
		t.Fatalf("decode outdated: %v\n%s", err, outdatedOut)
	}
	foundOutdated := false
	for _, e := range outdated {
		if e.Bundle == "forge-doctor" && e.Outdated && e.InstalledVersion == "0.1.0" {
			foundOutdated = true
		}
	}
	if !foundOutdated {
		t.Fatalf("expected forge-doctor outdated from 0.1.0, got %+v", outdated)
	}

	// 4. Failure mode (a): tampered blob SHA-256 mismatch refused cleanly BEFORE modifying installed bundle or bundles.lock.
	bundleDir := filepath.Join(cfgDir, "bundles", "forge-doctor")
	activeV1Dir, ok := resolveActiveBundleDir(bundleDir)
	if !ok {
		t.Fatalf("expected active generation dir under %s", bundleDir)
	}
	beforeExe, err := os.ReadFile(filepath.Join(activeV1Dir, "forge-doctor"))
	if err != nil {
		t.Fatal(err)
	}
	beforeLock, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = runProviderCLI(t, cfgPath, missingSock, t.TempDir(), "provider", "update", "forge-doctor", "--ref", "forge/bundles/forge-doctor:tampered", "--offline", "--yes")
	if reasonOf(err) != "SW_MODULE_UPGRADE_DIGEST_MISMATCH" {
		t.Fatalf("tampered blob err=%v, want SW_MODULE_UPGRADE_DIGEST_MISMATCH", err)
	}
	afterActiveDir, _ := resolveActiveBundleDir(bundleDir)
	afterExe, _ := os.ReadFile(filepath.Join(afterActiveDir, "forge-doctor"))
	afterLock, _ := os.ReadFile(lockPath)
	if !bytes.Equal(beforeExe, afterExe) || !bytes.Equal(beforeLock, afterLock) {
		t.Fatal("tampered update modified installed executable or bundles.lock")
	}

	// 5. Promote check: seed prior authoritative class.json on v1, verify --promote refuses without conformance (0.2.1) and succeeds with signed conformance (0.2.0).
	priorClassBytes, _ := json.Marshal(bundleClassRecord{
		Class:      "authoritative",
		Generation: v1.generation,
		Chain:      []string{"operator"},
	})
	if err := os.WriteFile(filepath.Join(bundleDir, bundleClassFile), priorClassBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = runProviderCLI(t, cfgPath, missingSock, t.TempDir(), "provider", "update", "forge-doctor", "--ref", "forge/bundles/forge-doctor:0.2.1", "--promote", "--offline", "--yes")
	if reasonOf(err) != "SW_MODULE_UPGRADE_PROMOTION_REFUSED" {
		t.Fatalf("missing conformance --promote err=%v, want SW_MODULE_UPGRADE_PROMOTION_REFUSED", err)
	}

	// Update to v0.2.0 with --promote via HTTPS mirror / OCI v2 -> preserves .previous/ and promotes authoritative.
	out, err = runProviderCLI(t, cfgPath, missingSock, t.TempDir(), "provider", "update", "forge-doctor", "--ref", "forge/bundles/forge-doctor:0.2.0", "--promote", "--offline", "--yes", "-o", "json")
	if err != nil {
		t.Fatalf("provider update v2 --promote: %v", err)
	}
	var res2 moduleUpgradeResult
	if err := json.Unmarshal([]byte(out), &res2); err != nil {
		t.Fatal(err)
	}
	if res2.Version != "0.2.0" || !res2.AutoPromoted || !res2.PreviousPreserved || res2.Class != "authoritative" {
		t.Fatalf("res2 = %+v", res2)
	}
	if _, err := os.Stat(filepath.Join(bundleDir, bundlePreviousDir, "manifest.json")); err != nil {
		t.Fatalf(".previous/manifest.json missing after upgrade: %v", err)
	}

	// 6. Offline rollback restores v0.1.0, removes .previous, updates bundles.lock; second rollback fails with NO_PREVIOUS.
	rbOut, err := runProviderCLI(t, cfgPath, missingSock, t.TempDir(), "provider", "rollback", "forge-doctor", "--offline", "-o", "json")
	if err != nil {
		t.Fatalf("provider rollback: %v", err)
	}
	var rbRes moduleUpgradeResult
	if err := json.Unmarshal([]byte(rbOut), &rbRes); err != nil {
		t.Fatal(err)
	}
	if !rbRes.RolledBack || rbRes.ToGeneration != v1.generation || rbRes.Version != "0.1.0" {
		t.Fatalf("rbRes = %+v", rbRes)
	}
	lockAfterRB, err := config.ReadBundlesLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if lockAfterRB.Bundles["forge-doctor"].Version != "0.1.0" || lockAfterRB.Bundles["forge-doctor"].BundleGeneration != v1.generation {
		t.Fatalf("lock after rollback = %+v", lockAfterRB.Bundles["forge-doctor"])
	}
	_, err = runProviderCLI(t, cfgPath, missingSock, t.TempDir(), "provider", "rollback", "forge-doctor", "--offline")
	if reasonOf(err) != "SW_MODULE_UPGRADE_NO_PREVIOUS" {
		t.Fatalf("second rollback err=%v, want SW_MODULE_UPGRADE_NO_PREVIOUS", err)
	}

	// 7. `forge provider lock` regenerates deterministic bundles.lock from bundles/ on disk.
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	lockOut, err := runProviderCLI(t, cfgPath, missingSock, t.TempDir(), "provider", "lock", "-o", "json")
	if err != nil {
		t.Fatalf("provider lock: %v", err)
	}
	if !strings.Contains(lockOut, `"bundles": 1`) {
		t.Fatalf("lockOut = %s", lockOut)
	}
	relocked, err := config.ReadBundlesLock(lockPath)
	if err != nil || relocked.Bundles["forge-doctor"].BundleGeneration != v1.generation {
		t.Fatalf("relocked = %+v, err=%v", relocked, err)
	}

	// 8. HTTPS mirror fetch update works cleanly too.
	out, err = runProviderCLI(t, cfgPath, missingSock, t.TempDir(), "provider", "update", "forge-doctor", "--registry", "https-mirror", "--version", "0.2.0", "--offline", "--yes", "-o", "json")
	if err != nil {
		t.Fatalf("https-mirror update: %v", err)
	}
	if !strings.Contains(out, `"version": "0.2.0"`) {
		t.Fatalf("https-mirror output = %s", out)
	}
}

func TestProviderUpdateAndRollbackOnlineCallsKernelModuleUpgradeV1(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fgm-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	schemaDoc := map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type":    "object",
		"properties": map[string]any{
			"bundle":                map[string]any{"type": "string"},
			"action":                map[string]any{"type": "string"},
			"registry":              map[string]any{"type": "string"},
			"reference":             map[string]any{"type": "string"},
			"version":               map[string]any{"type": "string"},
			"trust":                 map[string]any{"type": "string"},
			"promote_authoritative": map[string]any{"type": "boolean"},
		},
	}
	schemaDigest, err := kernel.DigestOf(schemaDoc)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var calls []contract.Intent
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/daemon":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"arguments": map[string]string{"daemon": "dmn_test"},
				"rows":      []any{},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/views/registry"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor":   "cur_1",
				"coverage": []any{},
				"rows": []map[string]any{
					{"capability": capability.KernelModuleUpgradeV1, "schema_in": string(schemaDigest)},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/schemas/"+string(schemaDigest):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"contract_version": 8,
				"digest":           string(schemaDigest),
				"dialect":          "https://json-schema.org/draft/2020-12/schema",
				"schema":           schemaDoc,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/intents":
			var in contract.Intent
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			calls = append(calls, in)
			mu.Unlock()
			action, _ := in.Arguments["action"].(string)
			bundle, _ := in.Arguments["bundle"].(string)
			op := contract.Operation{
				ID:         "op_test_" + action,
				Capability: in.Capability,
				State:      contract.OperationStateSucceeded,
				Result: &map[string]any{
					"bundle":             bundle,
					"action":             action,
					"to_generation":      "sha256:" + strings.Repeat("a", 64),
					"version":            "0.2.0",
					"trust":              "trusted",
					"class":              "authoritative",
					"auto_promoted":      true,
					"previous_preserved": action == "upgrade",
					"rolled_back":        action == "rollback",
				},
			}
			_ = json.NewEncoder(w).Encode(op)
		default:
			http.NotFound(w, r)
		}
	})}
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Close() })

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "forge.yaml")
	if err := os.WriteFile(cfgPath, []byte("bundle_registries:\n  ghcr:\n    kind: oci\n    url: https://ghcr.io/v2\nbundles:\n  forge-doctor:\n    registry: ghcr\n    version: \"0.2.0\"\n    trust: trusted\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	intentsDir := t.TempDir()
	out, err := runProviderCLI(t, cfgPath, socket, intentsDir, "provider", "update", "forge-doctor", "--promote", "--yes", "-o", "json")
	if err != nil {
		t.Fatalf("online update failed: %v", err)
	}
	if !strings.Contains(out, `"auto_promoted": true`) {
		t.Fatalf("online update output = %s", out)
	}

	rbOut, err := runProviderCLI(t, cfgPath, socket, intentsDir, "provider", "rollback", "forge-doctor", "-o", "json")
	if err != nil {
		t.Fatalf("online rollback failed: %v", err)
	}
	if !strings.Contains(rbOut, `"rolled_back": true`) {
		t.Fatalf("online rollback output = %s", rbOut)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("expected 2 daemon intents, got %d: %+v", len(calls), calls)
	}
	if calls[0].Capability != capability.KernelModuleUpgradeV1 || calls[0].Arguments["action"] != "upgrade" || calls[0].Arguments["promote_authoritative"] != true {
		t.Fatalf("first call = %+v", calls[0])
	}
	if calls[1].Capability != capability.KernelModuleUpgradeV1 || calls[1].Arguments["action"] != "rollback" {
		t.Fatalf("second call = %+v", calls[1])
	}
}

func TestProviderLockAndOfflineRollbackStress(t *testing.T) {
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "forge.yaml")
	if err := os.WriteFile(cfgPath, []byte("fleet:\n  local_name: stress\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bundleDir := filepath.Join(cfgDir, "bundles", "demo-bundle")
	prevDir := filepath.Join(bundleDir, bundlePreviousDir)
	if err := os.MkdirAll(prevDir, 0o750); err != nil {
		t.Fatal(err)
	}

	writeGen := func(dir, version, script string) {
		t.Helper()
		mBytes := []byte(fmt.Sprintf(`{"bundle":"demo-bundle","version":%q,"host":"subprocess"}`, version))
		sBytes := []byte(`{"type":"object"}`)
		eBytes := []byte(fakeBundleHelloScript(t, mBytes, script))
		eSHA := sha256RawHex(eBytes)
		instBytes, _ := json.Marshal(bundleInstallRecord{
			Executable:       "demo-bundle",
			ExecutableSHA256: eSHA,
			Trust:            "trusted",
		})
		for name, data := range map[string][]byte{
			"manifest.json": mBytes,
			"schemas.json":  sBytes,
			"install.json":  instBytes,
			"demo-bundle":   eBytes,
		} {
			mode := os.FileMode(0o600)
			if name == "demo-bundle" {
				mode = 0o700
			}
			if err := os.WriteFile(filepath.Join(dir, name), data, mode); err != nil {
				t.Fatal(err)
			}
		}
	}

	writeGen(bundleDir, "0.2.0", "#!/bin/sh\necho v2\n")
	writeGen(prevDir, "0.1.0", "#!/bin/sh\necho v1\n")

	opts := &globalOptions{configPath: cfgPath}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 4 {
		wg.Go(func() {
			_, err := providerLock(opts)
			if err != nil {
				errs <- err
			}
		})
	}
	wg.Go(func() {
		stressCfg := config.Config{
			Bundles: map[string]config.BundleDesiredConfig{
				"demo-bundle": {Trust: "trusted"},
			},
		}
		_, err := rollbackBundleOffline(context.Background(), filepath.Join(cfgDir, "bundles"), cfgDir, cfgPath, stressCfg, "demo-bundle")
		if err != nil {
			errs <- err
		}
	})
	wg.Wait()
	close(errs)
	for err := range errs {
		var typed *clierror.Error
		if errors.As(err, &typed) && typed.Code == "SW_MODULE_UPGRADE_DIGEST_MISMATCH" {
			t.Fatalf("unexpected digest race error: %v", err)
		}
		t.Fatalf("concurrent lock/rollback failed: %v", err)
	}

	lock, err := config.ReadBundlesLock(config.BundlesLockPathBeside(cfgPath))
	if err != nil {
		t.Fatalf("bundles.lock unreadable after concurrent lock/rollback: %v", err)
	}
	if _, ok := lock.Bundles["demo-bundle"]; !ok {
		t.Fatalf("demo-bundle missing from bundles.lock: %+v", lock)
	}
}

func TestRollbackBundleOfflineStripsInvalidConformance(t *testing.T) {
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "forge.yaml")
	if err := os.WriteFile(cfgPath, []byte("fleet:\n  local_name: rb\nbundles:\n  demo-bundle:\n    trust: trusted\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bundleDir := filepath.Join(cfgDir, "bundles", "demo-bundle")
	prevDir := filepath.Join(bundleDir, bundlePreviousDir)
	if err := os.MkdirAll(prevDir, 0o750); err != nil {
		t.Fatal(err)
	}

	mPrev := []byte(`{"bundle":"demo-bundle","version":"0.1.0","host":"subprocess"}`)
	sPrev := []byte(`{"type":"object"}`)
	ePrev := []byte(fakeBundleHelloScript(t, mPrev, "v1"))
	ePrevSHA := sha256RawHex(ePrev)
	badConf := []byte(`{"bundle":"demo-bundle","generation":"sha256:` + strings.Repeat("b", 64) + `","executable_sha256":"` + strings.Repeat("a", 64) + `","passed":true,"counts":{"passed":1,"failed":0,"skipped":0},"checks":[{"name":"ok","passed":true}]}`)
	badConfDigest := "sha256:" + sha256RawHex(badConf)
	instPrev, _ := json.Marshal(bundleInstallRecord{
		Executable:       "demo-bundle",
		ExecutableSHA256: ePrevSHA,
		Trust:            "trusted",
		Conformance:      badConfDigest,
	})
	for name, data := range map[string][]byte{
		"manifest.json":      mPrev,
		"schemas.json":       sPrev,
		"install.json":       instPrev,
		"demo-bundle":        ePrev,
		conformanceFile:      badConf,
		bundleConformanceSig: []byte("stale-sig"),
	} {
		mode := os.FileMode(0o600)
		if name == "demo-bundle" {
			mode = 0o700
		}
		if err := os.WriteFile(filepath.Join(prevDir, name), data, mode); err != nil {
			t.Fatal(err)
		}
	}

	cfg := config.Config{
		Bundles: map[string]config.BundleDesiredConfig{
			"demo-bundle": {Trust: "trusted"},
		},
	}
	res, err := rollbackBundleOffline(context.Background(), filepath.Join(cfgDir, "bundles"), cfgDir, cfgPath, cfg, "demo-bundle")
	if err != nil {
		t.Fatalf("rollbackBundleOffline: %v", err)
	}
	activeDir := filepath.Join(bundleDir, strings.TrimPrefix(res.ToGeneration, "sha256:"))
	rawInst, err := os.ReadFile(filepath.Join(activeDir, "install.json"))
	if err != nil {
		t.Fatal(err)
	}
	var instMap map[string]any
	if err := json.Unmarshal(rawInst, &instMap); err != nil {
		t.Fatal(err)
	}
	if _, hasConf := instMap["conformance"]; hasConf {
		t.Fatalf("expected invalid conformance to be stripped from install.json, got %s", rawInst)
	}
	for _, f := range []string{conformanceFile, bundleConformanceSig} {
		if _, err := os.Stat(filepath.Join(activeDir, f)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be omitted from rolled-back generation, stat err=%v", f, err)
		}
	}
	lock, err := config.ReadBundlesLock(config.BundlesLockPathBeside(cfgPath))
	if err != nil {
		t.Fatal(err)
	}
	if got := lock.Bundles["demo-bundle"].ConformanceDigest; got != "" {
		t.Fatalf("expected bundles.lock ConformanceDigest cleared, got %q", got)
	}
}

// TestOfflineUpdatePreservesOnlineSiblingPinAndEnforcesReadOnlyPayloads verifies Phase 4 (I5):
// online content-addressed v1 (<id>/<v1Hex>/ + .current) followed by offline v2 update:
//   - stages v2 into <id>/<v2Hex>/ with read-only payload files (0555 exec / 0444 data)
//   - atomically swaps .current -> v2Hex
//   - preserves <id>/<v1Hex>/ intact so sibling Context pins survive daemon restart
//   - writes promoted class.json outside the immutable payload directory (.classes/<v2Hex>.json)
//   - refreshes bundles.lock consistently on content-addressed layouts.
func TestOfflineUpdatePreservesOnlineSiblingPinAndEnforcesReadOnlyPayloads(t *testing.T) {
	keysDir := t.TempDir()
	keygen(t, keysDir, "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(keysDir, "release"))

	v1 := makeSignedBundleFixture(t, keysDir, "release", "acme-pack", "0.1.0", "#!/bin/sh\necho v1\n", true)
	v2 := makeSignedBundleFixture(t, keysDir, "release", "acme-pack", "0.2.0", "#!/bin/sh\necho v2\n", true)

	localRoot := t.TempDir()
	v2Dir := filepath.Join(localRoot, "v2")
	if err := os.MkdirAll(v2Dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"manifest.json":      v2.manifestJSON,
		"schemas.json":       v2.schemasJSON,
		"acme-pack":          v2.exeBytes,
		bundleSignature:      v2.bundleSig,
		conformanceFile:      v2.conformanceJSON,
		bundleConformanceSig: v2.conformanceSig,
	} {
		mode := os.FileMode(0o600)
		if name == "acme-pack" {
			mode = 0o700
		}
		if err := os.WriteFile(filepath.Join(v2Dir, name), data, mode); err != nil {
			t.Fatal(err)
		}
	}

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "forge.yaml")
	forgeYAML := fmt.Sprintf("bundle_registries:\n  local:\n    kind: oci\n    url: file://%s\nbundles:\n  acme-pack:\n    registry: local\n    reference: file://%s\n    trust: trusted\n", localRoot, v2Dir)
	if err := os.WriteFile(cfgPath, []byte(forgeYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := &globalOptions{configPath: cfgPath}
	if err := signerAdd(io.Discard, opts, "release@example.com", filepath.Join(keysDir, "release.pub")); err != nil {
		t.Fatal(err)
	}

	// Simulate an existing online Rust install of v1 under bundles/acme-pack/<v1Hex>/ + .current.
	bundleDir := filepath.Join(cfgDir, "bundles", "acme-pack")
	v1Hex, err := generationDigestHex(v1.generation)
	if err != nil {
		t.Fatal(err)
	}
	v1Dir := filepath.Join(bundleDir, v1Hex)
	v1Install, _ := json.MarshalIndent(bundleInstallRecord{
		Executable:       "acme-pack",
		ExecutableSHA256: v1.exeSHA256,
		Trust:            "trusted",
		Signer:           "release@example.com",
		Conformance:      v1.conformanceDig,
	}, "", "  ")
	if err := writeImmutablePayloadDir(v1Dir, "acme-pack", map[string]bundleFileSpec{
		"manifest.json":      {data: v1.manifestJSON, mode: 0o444},
		"schemas.json":       {data: v1.schemasJSON, mode: 0o444},
		"install.json":       {data: append(v1Install, '\n'), mode: 0o444},
		"acme-pack":          {data: v1.exeBytes, mode: 0o555},
		bundleSignature:      {data: v1.bundleSig, mode: 0o444},
		conformanceFile:      {data: v1.conformanceJSON, mode: 0o444},
		bundleConformanceSig: {data: v1.conformanceSig, mode: 0o444},
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, bundleCurrentFile), []byte(v1Hex), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeBundleClassSidecar(bundleDir, v1.generation, bundleClassRecord{
		Class:      "authoritative",
		Generation: v1.generation,
		Chain:      []string{"operator", "supervisor"},
		Report:     v1.conformanceDig,
	}); err != nil {
		t.Fatal(err)
	}

	// Verify bundles.lock refresh works on content-addressed v1 layout.
	if err := upsertBundleLockFromDir(cfgPath, bundleDir, "acme-pack", "local", "file://"+v2Dir); err != nil {
		t.Fatalf("upsertBundleLockFromDir on CAS v1: %v", err)
	}
	lockV1, err := config.ReadBundlesLock(config.BundlesLockPathBeside(cfgPath))
	if err != nil || lockV1.Bundles["acme-pack"].BundleGeneration != v1.generation {
		t.Fatalf("lockV1 = %+v, err=%v", lockV1, err)
	}

	// Run offline update to v2 with --promote.
	missingSock := filepath.Join(cfgDir, "missing.sock")
	out, err := runProviderCLI(t, cfgPath, missingSock, t.TempDir(), "provider", "update", "acme-pack", "--ref", "file://"+v2Dir, "--promote", "--offline", "--yes", "-o", "json")
	if err != nil {
		t.Fatalf("offline update v2: %v", err)
	}
	var res moduleUpgradeResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode res: %v\n%s", err, out)
	}
	if res.ToGeneration != v2.generation || res.Class != "authoritative" || !res.PreviousPreserved {
		t.Fatalf("unexpected v2 result: %+v", res)
	}

	// 1. .current now points to v2Hex.
	v2Hex, err := generationDigestHex(v2.generation)
	if err != nil {
		t.Fatal(err)
	}
	curBytes, err := os.ReadFile(filepath.Join(bundleDir, bundleCurrentFile))
	if err != nil || strings.TrimSpace(string(curBytes)) != v2Hex {
		t.Fatalf(".current = %q (err=%v), want %q", string(curBytes), err, v2Hex)
	}

	// 2. Sibling v1 digest directory MUST remain intact (never wiped by offline update).
	if _, err := os.Stat(filepath.Join(v1Dir, "manifest.json")); err != nil {
		t.Fatalf("sibling v1 generation directory was wiped: %v", err)
	}
	if _, err := os.Stat(filepath.Join(v1Dir, "acme-pack")); err != nil {
		t.Fatalf("sibling v1 executable was wiped: %v", err)
	}

	// 3. v2 payload files are read-only (0555 exec / 0444 data), and class.json lives in .classes/.
	v2DirInstalled := filepath.Join(bundleDir, v2Hex)
	exeInfo, err := os.Stat(filepath.Join(v2DirInstalled, "acme-pack"))
	if err != nil || exeInfo.Mode().Perm() != 0o555 {
		t.Fatalf("v2 executable mode = %o (err=%v), want 0555", exeInfo.Mode().Perm(), err)
	}
	manInfo, err := os.Stat(filepath.Join(v2DirInstalled, "manifest.json"))
	if err != nil || manInfo.Mode().Perm() != 0o444 {
		t.Fatalf("v2 manifest.json mode = %o (err=%v), want 0444", manInfo.Mode().Perm(), err)
	}
	if _, err := os.Stat(filepath.Join(v2DirInstalled, bundleClassFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mutable class.json must not live inside immutable payload dir, stat err=%v", err)
	}
	if rec, ok := readBundleClass(bundleDir, v2.generation); !ok || rec.Class != "authoritative" {
		t.Fatalf("expected authoritative class sidecar for v2, got %+v ok=%v", rec, ok)
	}

	// 4. Offline rollback restores .current -> v1Hex while keeping v2Hex intact too.
	rbOut, err := runProviderCLI(t, cfgPath, missingSock, t.TempDir(), "provider", "rollback", "acme-pack", "--offline", "-o", "json")
	if err != nil {
		t.Fatalf("offline rollback: %v", err)
	}
	var rbRes moduleUpgradeResult
	if err := json.Unmarshal([]byte(rbOut), &rbRes); err != nil {
		t.Fatal(err)
	}
	if !rbRes.RolledBack || rbRes.ToGeneration != v1.generation || rbRes.Class != "authoritative" {
		t.Fatalf("unexpected rollback result: %+v", rbRes)
	}
	curAfterRB, err := os.ReadFile(filepath.Join(bundleDir, bundleCurrentFile))
	if err != nil || strings.TrimSpace(string(curAfterRB)) != v1Hex {
		t.Fatalf(".current after rollback = %q (err=%v), want %q", string(curAfterRB), err, v1Hex)
	}
	if _, err := os.Stat(filepath.Join(v2DirInstalled, "manifest.json")); err != nil {
		t.Fatalf("sibling v2 generation dir was removed by rollback: %v", err)
	}
}

func TestOfflineBundleStoreSecurityCanonicalStateRootAndPointerValidation(t *testing.T) {
	// P0: Reject empty, dot, and path-bearing bundle IDs before any filesystem mutation.
	for _, bad := range []string{"", ".", "..", "../escape", "a/b", ".hidden", "BadUpper", "a\\b"} {
		if err := validateBundleID(bad); err == nil {
			t.Fatalf("expected validateBundleID(%q) to fail", bad)
		}
	}
	if err := validateBundleID("vsware-somewhere-pack"); err != nil {
		t.Fatalf("valid bundle ID rejected: %v", err)
	}

	// P0: Reject symlinked bundle directories and symlinked payload files on readNonDotBundleFiles.
	root := t.TempDir()
	outside := t.TempDir()
	symlinkDir := filepath.Join(root, "evil-pack")
	if err := os.Symlink(outside, symlinkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := safeBundleDir(root, "evil-pack"); err == nil {
		t.Fatal("expected symlinked bundle dir to be rejected")
	}
	payloadDir := filepath.Join(root, "good-pack")
	if err := os.MkdirAll(payloadDir, 0o750); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretPath, filepath.Join(payloadDir, "leaked.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := readNonDotBundleFiles(payloadDir); err == nil {
		t.Fatal("expected readNonDotBundleFiles to reject symlink payload")
	}

	// P0: writeBundleClassSidecar refuses a symlinked .classes directory escaping bundleDir.
	sidecarBundle := filepath.Join(root, "sidecar-pack")
	if err := os.MkdirAll(sidecarBundle, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(sidecarBundle, bundleClassesDir)); err != nil {
		t.Fatal(err)
	}
	if err := writeBundleClassSidecar(sidecarBundle, "sha256:"+strings.Repeat("b", 64), bundleClassRecord{
		Class:      "authoritative",
		Generation: "sha256:" + strings.Repeat("b", 64),
		Chain:      []string{"operator"},
	}); err == nil {
		t.Fatal("expected writeBundleClassSidecar to refuse symlinked .classes directory")
	}

	// P0: cleanLegacyFlatRootFiles deletes ONLY known outgoing bundle payload files, never arbitrary user files.
	legacyDir := filepath.Join(root, "legacy-pack")
	if err := os.MkdirAll(legacyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "manifest.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "unrelated-note.txt"), []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanLegacyFlatRootFiles(legacyDir, "legacy-exe")
	if _, err := os.Stat(filepath.Join(legacyDir, "manifest.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected manifest.json removed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(legacyDir, "unrelated-note.txt")); err != nil {
		t.Fatalf("unrelated top-level file must NOT be deleted: %v", err)
	}

	// P1/P2: Missing .current in a CAS directory with generation subdirs fails explicitly AND
	// commitContentAddressedBundle refuses to overwrite corrupt/missing .current.
	casDir := filepath.Join(root, "cas-pack")
	genHex := strings.Repeat("a", 64)
	if err := os.MkdirAll(filepath.Join(casDir, genHex), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(casDir, genHex, "manifest.json"), []byte("{}"), 0o444); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveActiveBundleDirChecked(casDir); err == nil {
		t.Fatal("expected missing .current in CAS dir to fail explicitly")
	}
	if _, err := commitContentAddressedBundle(casDir, "cas-pack", "sha256:"+genHex, "cas-pack", map[string]bundleFileSpec{
		"manifest.json": {data: []byte("{}"), mode: 0o444},
		"cas-pack":      {data: []byte("#!/bin/sh\n"), mode: 0o555},
	}, true); reasonOf(err) != "SW_BUNDLE_POINTER_INVALID" {
		t.Fatalf("expected commitContentAddressedBundle to fail closed on missing .current, got err=%v", err)
	}

	// P1: Split-root online (state/bundles) -> offline v2 writes to state/bundles (NOT config/bundles),
	// so state/bundles precedence sees v2 while preserving v1 for sibling Contexts.
	keysDir := t.TempDir()
	keygen(t, keysDir, "-q", "-t", "ed25519", "-N", "", "-C", "release", "-f", "release")
	v1 := makeSignedBundleFixture(t, keysDir, "release", "split-pack", "1.0.0", "#!/bin/sh\necho v1\n", true)
	v2 := makeSignedBundleFixture(t, keysDir, "release", "split-pack", "2.0.0", "#!/bin/sh\necho v2\n", true)
	v2Src := filepath.Join(t.TempDir(), "v2-src")
	if err := os.MkdirAll(v2Src, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"manifest.json":      v2.manifestJSON,
		"schemas.json":       v2.schemasJSON,
		"split-pack":         v2.exeBytes,
		bundleSignature:      v2.bundleSig,
		conformanceFile:      v2.conformanceJSON,
		bundleConformanceSig: v2.conformanceSig,
	} {
		mode := os.FileMode(0o600)
		if name == "split-pack" {
			mode = 0o700
		}
		if err := os.WriteFile(filepath.Join(v2Src, name), data, mode); err != nil {
			t.Fatal(err)
		}
	}

	cfgDir := t.TempDir()
	stateDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.toml")
	cfgTOML := fmt.Sprintf("[bundle_registries.local]\nkind = \"oci\"\nurl = \"file://%s\"\n\n[bundles.split-pack]\nregistry = \"local\"\nreference = \"file://%s\"\ntrust = \"trusted\"\n", filepath.Dir(v2Src), v2Src)
	if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := &globalOptions{configPath: cfgPath}
	if err := signerAdd(io.Discard, opts, "release@example.com", filepath.Join(keysDir, "release.pub")); err != nil {
		t.Fatal(err)
	}

	// Simulate online Rust install of v1 in stateDir/bundles/split-pack/<v1Hex>/.
	stateBundleDir := filepath.Join(stateDir, "bundles", "split-pack")
	v1Hex, err := generationDigestHex(v1.generation)
	if err != nil {
		t.Fatal(err)
	}
	v1Install, _ := json.MarshalIndent(bundleInstallRecord{
		Executable:       "split-pack",
		ExecutableSHA256: v1.exeSHA256,
		Trust:            "trusted",
		Signer:           "release@example.com",
		Conformance:      v1.conformanceDig,
	}, "", "  ")
	if err := writeImmutablePayloadDir(filepath.Join(stateBundleDir, v1Hex), "split-pack", map[string]bundleFileSpec{
		"manifest.json":      {data: v1.manifestJSON, mode: 0o444},
		"schemas.json":       {data: v1.schemasJSON, mode: 0o444},
		"install.json":       {data: append(v1Install, '\n'), mode: 0o444},
		"split-pack":         {data: v1.exeBytes, mode: 0o555},
		bundleSignature:      {data: v1.bundleSig, mode: 0o444},
		conformanceFile:      {data: v1.conformanceJSON, mode: 0o444},
		bundleConformanceSig: {data: v1.conformanceSig, mode: 0o444},
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateBundleDir, bundleCurrentFile), []byte(v1Hex), 0o600); err != nil {
		t.Fatal(err)
	}

	stateSock := filepath.Join(stateDir, "sw-api.sock")
	out, err := runProviderCLI(t, cfgPath, stateSock, t.TempDir(), "provider", "update", "split-pack", "--ref", "file://"+v2Src, "--offline", "--yes", "-o", "json")
	if err != nil {
		t.Fatalf("offline split-root update failed: %v", err)
	}
	var res moduleUpgradeResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode res: %v\n%s", err, out)
	}
	if res.ToGeneration != v2.generation {
		t.Fatalf("ToGeneration = %q, want %q", res.ToGeneration, v2.generation)
	}
	v2Hex, err := generationDigestHex(v2.generation)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := os.ReadFile(filepath.Join(stateBundleDir, bundleCurrentFile))
	if err != nil || strings.TrimSpace(string(cur)) != v2Hex {
		t.Fatalf("stateDir .current = %q (err=%v), want %q", string(cur), err, v2Hex)
	}
	if _, err := os.Stat(filepath.Join(stateBundleDir, v1Hex, "manifest.json")); err != nil {
		t.Fatalf("sibling v1 generation must remain intact under stateDir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "bundles", "split-pack")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("offline update must write to stateDir/bundles, not cfgDir/bundles (stat err=%v)", err)
	}
	// provider lock with the same stateSock must report v2 from stateDir/bundles.
	lockOut, err := runProviderCLI(t, cfgPath, stateSock, t.TempDir(), "provider", "lock", "-o", "json")
	if err != nil {
		t.Fatalf("provider lock failed: %v", err)
	}
	if !strings.Contains(lockOut, v2.generation) {
		t.Fatalf("provider lock did not report v2 from stateDir/bundles: %s", lockOut)
	}

	// P1 #3 (Option 1): unsigned update MUST be refused with SW_EXTENSION_SIGNATURE even when
	// config.toml explicitly sets trust = "trusted".
	unsignedSrc := filepath.Join(t.TempDir(), "v2-unsigned")
	if err := os.MkdirAll(unsignedSrc, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"manifest.json": v2.manifestJSON,
		"schemas.json":  v2.schemasJSON,
		"split-pack":    v2.exeBytes,
	} {
		mode := os.FileMode(0o600)
		if name == "split-pack" {
			mode = 0o700
		}
		if err := os.WriteFile(filepath.Join(unsignedSrc, name), data, mode); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := runProviderCLI(t, cfgPath, stateSock, t.TempDir(), "provider", "update", "split-pack", "--ref", "file://"+unsignedSrc, "--offline", "--yes"); reasonOf(err) != "SW_EXTENSION_SIGNATURE" {
		t.Fatalf("expected SW_EXTENSION_SIGNATURE for unsigned trusted update, got err=%v", err)
	}

	// P1 #3 (Option 1): omitting trust in config.toml MUST default to "untrusted" (never inherit
	// "trusted" from the installed on-disk install.json).
	cfgOmittedTrust := fmt.Sprintf("[bundle_registries.local]\nkind = \"oci\"\nurl = \"file://%s\"\n\n[bundles.split-pack]\nregistry = \"local\"\nreference = \"file://%s\"\n", filepath.Dir(v2Src), v2Src)
	if err := os.WriteFile(cfgPath, []byte(cfgOmittedTrust), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runProviderCLI(t, cfgPath, stateSock, t.TempDir(), "provider", "update", "split-pack", "--ref", "file://"+v2Src, "--offline", "--yes"); err != nil {
		t.Fatalf("signed update with omitted config trust failed: %v", err)
	}
	metaAfterOmitted, err := readInstalledMetadataFromDir(filepath.Join(stateBundleDir, v2Hex), "split-pack")
	if err != nil {
		t.Fatal(err)
	}
	if metaAfterOmitted.Trust != "untrusted" {
		t.Fatalf("expected omitted config trust to write trust=untrusted, got %q", metaAfterOmitted.Trust)
	}

	// P1 #6: repairing a damaged active v2 payload MUST preserve the valid v1 .previous rollback
	// intact instead of overwriting .previous with damaged v2 bytes.
	if err := os.Chmod(filepath.Join(stateBundleDir, v2Hex, "split-pack"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateBundleDir, v2Hex, "split-pack"), []byte("corrupted!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runProviderCLI(t, cfgPath, stateSock, t.TempDir(), "provider", "update", "split-pack", "--ref", "file://"+v2Src, "--offline", "--yes"); err != nil {
		t.Fatalf("same-digest repair of damaged active payload failed: %v", err)
	}
	prevExe, err := os.ReadFile(filepath.Join(stateBundleDir, bundlePreviousDir, "split-pack"))
	if err != nil {
		t.Fatalf("expected .previous executable to remain intact: %v", err)
	}
	if !bytes.Equal(prevExe, v1.exeBytes) {
		t.Fatalf(".previous was corrupted during damaged-active repair: got %q, want v1 bytes", string(prevExe))
	}

	// P1 #6: a damaged, non-empty bundle.sig in active v2 MUST fail cryptographic verification
	// so upgrading to v3 never rotates the broken v2 over the intact v1 .previous backup.
	if err := os.Chmod(filepath.Join(stateBundleDir, v2Hex, bundleSignature), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateBundleDir, v2Hex, bundleSignature), []byte("-----BEGIN SSH SIGNATURE-----\ncorrupted\n-----END SSH SIGNATURE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v3 := makeSignedBundleFixture(t, keysDir, "release", "split-pack", "0.3.0", "#!/bin/sh\necho v3\n", true)
	v3Src := filepath.Join(t.TempDir(), "v3-src")
	if err := os.MkdirAll(v3Src, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"manifest.json":      v3.manifestJSON,
		"schemas.json":       v3.schemasJSON,
		"split-pack":         v3.exeBytes,
		bundleSignature:      v3.bundleSig,
		conformanceFile:      v3.conformanceJSON,
		bundleConformanceSig: v3.conformanceSig,
	} {
		mode := os.FileMode(0o600)
		if name == "split-pack" {
			mode = 0o700
		}
		if err := os.WriteFile(filepath.Join(v3Src, name), data, mode); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := runProviderCLI(t, cfgPath, stateSock, t.TempDir(), "provider", "update", "split-pack", "--ref", "file://"+v3Src, "--offline", "--yes"); err != nil {
		t.Fatalf("update over signature-damaged v2 to v3 failed: %v", err)
	}
	prevAfterV3, err := os.ReadFile(filepath.Join(stateBundleDir, bundlePreviousDir, "split-pack"))
	if err != nil {
		t.Fatalf("expected .previous executable to remain v1 after v3 over sig-damaged v2: %v", err)
	}
	if !bytes.Equal(prevAfterV3, v1.exeBytes) {
		t.Fatalf(".previous was overwritten by sig-damaged v2: got %q, want v1 bytes", string(prevAfterV3))
	}

	// P1 #3: offline rollback to an older trusted .previous MUST apply current host config trust
	// (omitted -> "untrusted"), never restoring the older "trusted" tier.
	if _, err := runProviderCLI(t, cfgPath, stateSock, t.TempDir(), "provider", "rollback", "split-pack", "--offline"); err != nil {
		t.Fatalf("offline rollback failed: %v", err)
	}
	rolledBackMeta, err := readInstalledMetadataFromDir(filepath.Join(stateBundleDir, v1Hex), "split-pack")
	if err != nil {
		t.Fatal(err)
	}
	if rolledBackMeta.Trust != "untrusted" {
		t.Fatalf("expected rollback to enforce current host trust=untrusted, got %q", rolledBackMeta.Trust)
	}

	// P0 #1: file:// fetcher MUST refuse install.json executable path traversal before reading.
	evilParent := t.TempDir()
	if err := os.WriteFile(filepath.Join(evilParent, "escape.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	evilSrc := filepath.Join(evilParent, "evil-bundle")
	if err := os.MkdirAll(evilSrc, 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(evilSrc, "manifest.json"), v3.manifestJSON, 0o600)
	_ = os.WriteFile(filepath.Join(evilSrc, "schemas.json"), v3.schemasJSON, 0o600)
	_ = os.WriteFile(filepath.Join(evilSrc, "install.json"), []byte(`{"executable":"../escape.txt"}`), 0o600)
	if _, err := runProviderCLI(t, cfgPath, stateSock, t.TempDir(), "provider", "update", "split-pack", "--ref", "file://"+evilSrc, "--offline", "--yes"); reasonOf(err) != "SW_MODULE_UPGRADE_FETCH_FAILED" {
		t.Fatalf("expected SW_MODULE_UPGRADE_FETCH_FAILED for path-traversal install.json executable, got err=%v", err)
	}

	// P1 #4: moving --socket beside a decoy bundles/ dir NEVER redirects NewRootCommand away from DaemonStore/SW_STORE.
	decoyDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(decoyDir, "bundles"), 0o750); err != nil {
		t.Fatal(err)
	}
	movedSock := filepath.Join(decoyDir, "moved-sw-api.sock")
	customState := t.TempDir()
	customStore := filepath.Join(customState, "swd.db")
	var outBuf, errBuf bytes.Buffer
	cmd := NewRootCommand(Dependencies{
		In:           nilReader{},
		Out:          &outBuf,
		ErrOut:       &errBuf,
		DaemonSocket: movedSock,
		DaemonStore:  customStore,
		IntentDir:    t.TempDir(),
	})
	cmd.SetArgs([]string{"--config", cfgPath, "provider", "update", "split-pack", "--ref", "file://" + v3Src, "--offline", "--yes", "-o", "json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("NewRootCommand update with moved socket + custom DaemonStore failed: %v\nstderr=%s", err, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(customState, "bundles", "split-pack", bundleCurrentFile)); err != nil {
		t.Fatalf("expected customState/bundles/split-pack/.current to exist: %v", err)
	}
	if _, err := os.Stat(filepath.Join(decoyDir, "bundles", "split-pack")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("decoy bundles dir beside moved socket must never be written (stat err=%v)", err)
	}
}

func TestRound5SidecarRelativeSymlinkRollbackDowngradeAndFlatMigrationRetry(t *testing.T) {
	// P0 #1: writeBundleClassSidecar MUST refuse a relative symlink inside the same bundles/ store.
	storeDir := t.TempDir()
	realBundle := filepath.Join(storeDir, "target-pack")
	if err := os.MkdirAll(realBundle, 0o750); err != nil {
		t.Fatal(err)
	}
	relLinkBundle := filepath.Join(storeDir, "evil-pack")
	if err := os.Symlink("target-pack", relLinkBundle); err != nil {
		t.Fatal(err)
	}
	gen := "sha256:" + strings.Repeat("a", 64)
	if err := writeBundleClassSidecar(relLinkBundle, gen, bundleClassRecord{
		Generation: gen,
		Class:      "authoritative",
	}); reasonOf(err) != "SW_BUNDLE_INVALID" {
		t.Fatalf("expected SW_BUNDLE_INVALID for relative in-store symlink, got err=%v", err)
	}
	if _, statErr := os.Stat(filepath.Join(realBundle, bundleClassesDir)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("relative symlink sidecar write must never touch sibling target-pack/.classes (err=%v)", statErr)
	}

	// P1 #3: offline rollback to an unsigned formerly-trusted .previous under host downgrade
	// to untrusted MUST fail with SW_EXTENSION_SIGNATURE and preserve .previous untouched.
	keysDir := t.TempDir()
	keygen(t, keysDir, "-q", "-t", "ed25519", "-N", "", "-C", "release", "-f", "release")
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.toml")
	stateDir := t.TempDir()
	stateSock := filepath.Join(stateDir, "sw-api.sock")
	t.Setenv("SW_STATE_DIR", stateDir)
	if err := os.WriteFile(cfgPath, []byte("[bundles.rb-pack]\ntrust = \"untrusted\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := &globalOptions{configPath: cfgPath}
	if err := signerAdd(io.Discard, opts, "release@example.com", filepath.Join(keysDir, "release.pub")); err != nil {
		t.Fatal(err)
	}
	rbBundleDir := filepath.Join(stateDir, "bundles", "rb-pack")
	prevDir := filepath.Join(rbBundleDir, bundlePreviousDir)
	if err := os.MkdirAll(prevDir, 0o750); err != nil {
		t.Fatal(err)
	}
	signedV1 := makeSignedBundleFixture(t, keysDir, "release", "rb-pack", "1.0.0", "#!/bin/sh\necho v1\n", true)
	unsignedInstall := []byte(fmt.Sprintf(`{"executable":"rb-pack","executable_sha256":%q,"trust":"trusted"}`, signedV1.exeSHA256))
	_ = os.WriteFile(filepath.Join(prevDir, "manifest.json"), signedV1.manifestJSON, 0o600)
	_ = os.WriteFile(filepath.Join(prevDir, "schemas.json"), signedV1.schemasJSON, 0o600)
	_ = os.WriteFile(filepath.Join(prevDir, "install.json"), unsignedInstall, 0o600)
	_ = os.WriteFile(filepath.Join(prevDir, "rb-pack"), signedV1.exeBytes, 0o700)

	if _, err := runProviderCLI(t, cfgPath, stateSock, t.TempDir(), "provider", "rollback", "rb-pack", "--offline"); reasonOf(err) != "SW_EXTENSION_SIGNATURE" {
		t.Fatalf("expected SW_EXTENSION_SIGNATURE for unsigned formerly-trusted .previous under untrusted host config, got err=%v", err)
	}
	if !fileExists(filepath.Join(prevDir, "manifest.json")) {
		t.Fatalf("failed rollback MUST preserve .previous untouched")
	}

	// P1 #3: when .previous records a mismatched signer, offline rollback MUST refuse with
	// SW_EXTENSION_SIGNATURE and preserve .previous; when .previous has a valid signature
	// with no recorded signer, rollback persists the verified principal into install.json.
	v1Hex, err := generationDigestHex(signedV1.generation)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeBundleClassSidecar(rbBundleDir, signedV1.generation, bundleClassRecord{
		Generation: signedV1.generation,
		Class:      "authoritative",
	}); err != nil {
		t.Fatal(err)
	}
	mismatchedInstall := []byte(fmt.Sprintf(`{"executable":"rb-pack","executable_sha256":%q,"trust":"trusted","signer":"other@example.com"}`, signedV1.exeSHA256))
	_ = os.WriteFile(filepath.Join(prevDir, "install.json"), mismatchedInstall, 0o600)
	_ = os.WriteFile(filepath.Join(prevDir, bundleSignature), signedV1.bundleSig, 0o600)
	if _, err := runProviderCLI(t, cfgPath, stateSock, t.TempDir(), "provider", "rollback", "rb-pack", "--offline"); reasonOf(err) != "SW_EXTENSION_SIGNATURE" {
		t.Fatalf("expected SW_EXTENSION_SIGNATURE for mismatched .previous signer, got err=%v", err)
	}
	if !fileExists(filepath.Join(prevDir, "manifest.json")) {
		t.Fatalf("mismatched signer refusal MUST preserve .previous untouched")
	}

	// Signed .previous without recorded signer under untrusted downgrade MUST record verified principal
	// and clear any surviving authoritative sidecar.
	noSignerInstall := []byte(fmt.Sprintf(`{"executable":"rb-pack","executable_sha256":%q,"trust":"trusted"}`, signedV1.exeSHA256))
	_ = os.WriteFile(filepath.Join(prevDir, "install.json"), noSignerInstall, 0o600)
	if _, err := runProviderCLI(t, cfgPath, stateSock, t.TempDir(), "provider", "rollback", "rb-pack", "--offline"); err != nil {
		t.Fatalf("signed rollback under host downgrade failed: %v", err)
	}
	if _, ok := readBundleClass(rbBundleDir, signedV1.generation); ok {
		t.Fatalf("expected surviving authoritative sidecar for %s to be cleared on untrusted rollback", v1Hex)
	}
	restoredMeta, err := readInstalledMetadataFromDir(filepath.Join(rbBundleDir, v1Hex), "rb-pack")
	if err != nil {
		t.Fatal(err)
	}
	if restoredMeta.Signer != "release@example.com" || restoredMeta.Trust != "untrusted" {
		t.Fatalf("expected rollback to persist verified signer and untrusted tier, got %+v", restoredMeta)
	}

	// P1 #6: interrupted legacy flat migration (flat manifest.json + corrupt oldGenDir with
	// stripped execute bits + no .current) MUST retry cleanly and repair oldGenDir to mode 0555.
	flatDir := filepath.Join(stateDir, "bundles", "flat-pack")
	if err := os.MkdirAll(flatDir, 0o750); err != nil {
		t.Fatal(err)
	}
	flatV1 := makeSignedBundleFixture(t, keysDir, "release", "flat-pack", "1.0.0", "#!/bin/sh\necho flat-v1\n", true)
	flatV2 := makeSignedBundleFixture(t, keysDir, "release", "flat-pack", "2.0.0", "#!/bin/sh\necho flat-v2\n", true)
	flatV1Hex, err := generationDigestHex(flatV1.generation)
	if err != nil {
		t.Fatal(err)
	}
	flatV1Install := []byte(fmt.Sprintf(`{"executable":"flat-pack","executable_sha256":%q,"trust":"untrusted","signer":"release@example.com"}`, flatV1.exeSHA256))
	_ = os.WriteFile(filepath.Join(flatDir, "manifest.json"), flatV1.manifestJSON, 0o600)
	_ = os.WriteFile(filepath.Join(flatDir, "schemas.json"), flatV1.schemasJSON, 0o600)
	_ = os.WriteFile(filepath.Join(flatDir, "install.json"), flatV1Install, 0o600)
	_ = os.WriteFile(filepath.Join(flatDir, "flat-pack"), flatV1.exeBytes, 0o700)
	_ = os.WriteFile(filepath.Join(flatDir, bundleSignature), flatV1.bundleSig, 0o600)
	// Simulate crash leaving an oldGenDir whose executable had its execute bits stripped (0444).
	corruptOldGen := filepath.Join(flatDir, flatV1Hex)
	if err := os.MkdirAll(corruptOldGen, 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(corruptOldGen, "manifest.json"), flatV1.manifestJSON, 0o600)
	_ = os.WriteFile(filepath.Join(corruptOldGen, "schemas.json"), flatV1.schemasJSON, 0o600)
	_ = os.WriteFile(filepath.Join(corruptOldGen, "install.json"), flatV1Install, 0o600)
	_ = os.WriteFile(filepath.Join(corruptOldGen, "flat-pack"), flatV1.exeBytes, 0o444)
	_ = os.WriteFile(filepath.Join(corruptOldGen, bundleSignature), flatV1.bundleSig, 0o600)

	flatV2Install := []byte(fmt.Sprintf(`{"executable":"flat-pack","executable_sha256":%q,"trust":"untrusted","signer":"release@example.com"}`, flatV2.exeSHA256))
	if _, err := commitContentAddressedBundleWithSigners(
		context.Background(),
		filepath.Join(cfgDir, bundleSigners),
		flatDir,
		"flat-pack",
		flatV2.generation,
		"flat-pack",
		map[string]bundleFileSpec{
			"manifest.json": {data: flatV2.manifestJSON, mode: 0o444},
			"schemas.json":  {data: flatV2.schemasJSON, mode: 0o444},
			"install.json":  {data: flatV2Install, mode: 0o444},
			"flat-pack":     {data: flatV2.exeBytes, mode: 0o555},
			bundleSignature: {data: flatV2.bundleSig, mode: 0o444},
		},
		true,
	); err != nil {
		t.Fatalf("expected interrupted flat migration retry to succeed and repair oldGenDir, got err=%v", err)
	}
	repairedExeInfo, err := os.Stat(filepath.Join(corruptOldGen, "flat-pack"))
	if err != nil || repairedExeInfo.Mode()&0o111 == 0 {
		t.Fatalf("expected repaired oldGenDir executable to have execute bits restored (info=%v, err=%v)", repairedExeInfo, err)
	}

	// P1 #6: self-consistent payload placed under a mismatched CAS directory name named by
	// .current MUST NOT be considered intact and MUST preserve existing .previous on upgrade.
	mismatchDir := filepath.Join(stateDir, "bundles", "mismatch-pack")
	misV1 := makeSignedBundleFixture(t, keysDir, "release", "mismatch-pack", "1.0.0", "#!/bin/sh\necho mis-v1\n", true)
	misV2 := makeSignedBundleFixture(t, keysDir, "release", "mismatch-pack", "2.0.0", "#!/bin/sh\necho mis-v2\n", true)
	misV3 := makeSignedBundleFixture(t, keysDir, "release", "mismatch-pack", "3.0.0", "#!/bin/sh\necho mis-v3\n", true)
	wrongHex := strings.Repeat("b", 64)
	misV1Install := []byte(fmt.Sprintf(`{"executable":"mismatch-pack","executable_sha256":%q,"trust":"untrusted","signer":"release@example.com"}`, misV1.exeSHA256))
	misV2Install := []byte(fmt.Sprintf(`{"executable":"mismatch-pack","executable_sha256":%q,"trust":"untrusted","signer":"release@example.com"}`, misV2.exeSHA256))
	misV3Install := []byte(fmt.Sprintf(`{"executable":"mismatch-pack","executable_sha256":%q,"trust":"untrusted","signer":"release@example.com"}`, misV3.exeSHA256))
	if err := writeImmutablePayloadDir(filepath.Join(mismatchDir, bundlePreviousDir), "mismatch-pack", map[string]bundleFileSpec{
		"manifest.json": {data: misV1.manifestJSON, mode: 0o444},
		"schemas.json":  {data: misV1.schemasJSON, mode: 0o444},
		"install.json":  {data: misV1Install, mode: 0o444},
		"mismatch-pack": {data: misV1.exeBytes, mode: 0o555},
		bundleSignature: {data: misV1.bundleSig, mode: 0o444},
	}); err != nil {
		t.Fatal(err)
	}
	if err := writeImmutablePayloadDir(filepath.Join(mismatchDir, wrongHex), "mismatch-pack", map[string]bundleFileSpec{
		"manifest.json": {data: misV2.manifestJSON, mode: 0o444},
		"schemas.json":  {data: misV2.schemasJSON, mode: 0o444},
		"install.json":  {data: misV2Install, mode: 0o444},
		"mismatch-pack": {data: misV2.exeBytes, mode: 0o555},
		bundleSignature: {data: misV2.bundleSig, mode: 0o444},
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mismatchDir, bundleCurrentFile), []byte(wrongHex), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := commitContentAddressedBundleWithSigners(
		context.Background(),
		filepath.Join(cfgDir, bundleSigners),
		mismatchDir,
		"mismatch-pack",
		misV3.generation,
		"mismatch-pack",
		map[string]bundleFileSpec{
			"manifest.json": {data: misV3.manifestJSON, mode: 0o444},
			"schemas.json":  {data: misV3.schemasJSON, mode: 0o444},
			"install.json":  {data: misV3Install, mode: 0o444},
			"mismatch-pack": {data: misV3.exeBytes, mode: 0o555},
			bundleSignature: {data: misV3.bundleSig, mode: 0o444},
		},
		true,
	); err != nil {
		t.Fatalf("upgrade over mismatched-digest CAS dir failed: %v", err)
	}
	preservedPrevExe, err := os.ReadFile(filepath.Join(mismatchDir, bundlePreviousDir, "mismatch-pack"))
	if err != nil {
		t.Fatalf("expected .previous executable to remain intact: %v", err)
	}
	if !bytes.Equal(preservedPrevExe, misV1.exeBytes) {
		t.Fatalf("mismatched-digest active CAS payload clobbered .previous: got %q, want v1 bytes", string(preservedPrevExe))
	}
}
