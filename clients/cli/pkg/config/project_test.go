package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func projectManifestCorpusDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "core", "config", "testdata", "project-manifest"))
	if err != nil {
		t.Fatalf("resolve corpus dir: %v", err)
	}
	return dir
}

func TestSharedProjectManifestConformanceCorpus(t *testing.T) {
	t.Parallel()
	dir := projectManifestCorpusDir(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read corpus dir %s: %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)

	var validCount, invalidCount, ambiguousCount int
	for _, name := range names {
		full := filepath.Join(dir, name)
		info, statErr := os.Stat(full)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if info.IsDir() {
			expBytes, readErr := os.ReadFile(filepath.Join(full, "expected-error.json"))
			if readErr != nil {
				t.Fatalf("dir fixture %s missing expected-error.json: %v", name, readErr)
			}
			var expected struct {
				Reason   string `json:"reason"`
				Contains string `json:"contains"`
			}
			if err := json.Unmarshal(expBytes, &expected); err != nil {
				t.Fatalf("parse %s/expected-error.json: %v", name, err)
			}
			_, discErr := DiscoverProjectManifest(full)
			if discErr == nil {
				t.Fatalf("expected discovery error for %s, got nil", name)
			}
			if !strings.Contains(discErr.Error(), expected.Reason) {
				t.Fatalf("fixture %s: err=%q, want reason %q", name, discErr.Error(), expected.Reason)
			}
			if expected.Contains != "" && !strings.Contains(discErr.Error(), expected.Contains) {
				t.Fatalf("fixture %s: err=%q does not contain %q", name, discErr.Error(), expected.Contains)
			}
			ambiguousCount++
			continue
		}
		if !strings.HasSuffix(name, ".toml") {
			continue
		}
		stem := strings.TrimSuffix(name, ".toml")
		expectedOK := filepath.Join(dir, stem+".expected.json")
		expectedErr := filepath.Join(dir, stem+".expected-error.json")
		if isRegularFile(expectedOK) {
			manifest, loadErr := LoadProjectManifest(full)
			if loadErr != nil {
				t.Fatalf("valid fixture %s failed: %v", name, loadErr)
			}
			actualBytes, err := json.Marshal(manifest)
			if err != nil {
				t.Fatalf("marshal %s: %v", name, err)
			}
			var actualVal any
			if err := json.Unmarshal(actualBytes, &actualVal); err != nil {
				t.Fatalf("unmarshal actual %s: %v", name, err)
			}
			expBytes, err := os.ReadFile(expectedOK)
			if err != nil {
				t.Fatalf("read %s: %v", expectedOK, err)
			}
			var expDoc struct {
				Manifest    any    `json:"manifest"`
				TrustDigest string `json:"trust_digest"`
			}
			if err := json.Unmarshal(expBytes, &expDoc); err != nil {
				t.Fatalf("unmarshal expected %s: %v", expectedOK, err)
			}
			if !reflect.DeepEqual(actualVal, expDoc.Manifest) {
				expNorm, _ := json.MarshalIndent(expDoc.Manifest, "", "  ")
				actNorm, _ := json.MarshalIndent(actualVal, "", "  ")
				t.Fatalf("normalized JSON mismatch for %s:\nwant:\n%s\ngot:\n%s", name, expNorm, actNorm)
			}
			if expDoc.TrustDigest != "" {
				gotDigest, digestErr := ComputeProjectTrustDigest("/repo/demo", "default", manifest.Requires, "")
				if digestErr != nil {
					t.Fatalf("ComputeProjectTrustDigest(%s): %v", name, digestErr)
				}
				if gotDigest != expDoc.TrustDigest {
					t.Fatalf("trust_digest mismatch for %s: got %q, want %q", name, gotDigest, expDoc.TrustDigest)
				}
			}
			validCount++
		} else if isRegularFile(expectedErr) {
			expBytes, err := os.ReadFile(expectedErr)
			if err != nil {
				t.Fatalf("read %s: %v", expectedErr, err)
			}
			var expected struct {
				Reason   string `json:"reason"`
				Contains string `json:"contains"`
			}
			if err := json.Unmarshal(expBytes, &expected); err != nil {
				t.Fatalf("unmarshal %s: %v", expectedErr, err)
			}
			_, loadErr := LoadProjectManifest(full)
			if loadErr == nil {
				t.Fatalf("invalid fixture %s unexpectedly succeeded", name)
			}
			if !strings.Contains(loadErr.Error(), expected.Reason) {
				t.Fatalf("fixture %s: err=%q, want reason %q", name, loadErr.Error(), expected.Reason)
			}
			if expected.Contains != "" && !strings.Contains(loadErr.Error(), expected.Contains) {
				t.Fatalf("fixture %s: err=%q does not contain %q", name, loadErr.Error(), expected.Contains)
			}
			invalidCount++
		} else {
			t.Fatalf("fixture %s has neither .expected.json nor .expected-error.json", name)
		}
	}

	if validCount < 4 {
		t.Fatalf("expected >= 4 valid fixtures, got %d", validCount)
	}
	if invalidCount < 5 {
		t.Fatalf("expected >= 5 invalid fixtures, got %d", invalidCount)
	}
	if ambiguousCount < 1 {
		t.Fatalf("expected >= 1 ambiguous fixture, got %d", ambiguousCount)
	}
}

func TestGlobalPathSupportsConfigTOMLUnderSomewhere(t *testing.T) {
	t.Parallel()
	home := t.TempDir()

	swDir := filepath.Join(home, ".config", "somewhere")
	swCfg := filepath.Join(swDir, "config.toml")
	if got := GlobalPath(home); got != swCfg {
		t.Fatalf("default GlobalPath = %q, want %q", got, swCfg)
	}

	if err := os.MkdirAll(swDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Legacy forge.toml and forge.yaml are ignored (no dual-read shims in v0.1.0).
	if err := os.WriteFile(filepath.Join(swDir, "forge.toml"), []byte("default_context = \"personal\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(swDir, "forge.yaml"), []byte("fleet:\n  local_name: host\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := GlobalPath(home); got != swCfg {
		t.Fatalf("GlobalPath with legacy files = %q, want %q", got, swCfg)
	}

	configYaml := filepath.Join(swDir, "config.yaml")
	if err := os.WriteFile(configYaml, []byte("fleet:\n  local_name: host\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := GlobalPath(home); got != configYaml {
		t.Fatalf("GlobalPath with config.yaml = %q, want %q", got, configYaml)
	}

	if err := os.WriteFile(swCfg, []byte("default_context = \"personal\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := GlobalPath(home); got != swCfg {
		t.Fatalf("GlobalPath with somewhere/config.toml = %q, want %q", got, swCfg)
	}
}

func TestDiscoverProjectManifestSeparationAndMutualExclusion(t *testing.T) {
	t.Parallel()

	// 1. Upward walk discovers somewhere.toml from nested subdir.
	root := t.TempDir()
	nested := filepath.Join(root, "apps", "web", "src")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	swPath := filepath.Join(root, "somewhere.toml")
	if err := os.WriteFile(swPath, []byte("[workspace]\nname = \"demo\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := DiscoverProjectManifest(nested)
	if err != nil || found == nil {
		t.Fatalf("DiscoverProjectManifest(%s) = %+v, err=%v", nested, found, err)
	}
	if found.Kind != ProjectSourceTOML || found.Path != swPath || found.Root != root {
		t.Fatalf("unexpected discovered project: %+v", found)
	}

	// 2. Upward walk discovers somewhere.env.ts when no somewhere.toml exists.
	dir2 := t.TempDir()
	bpPath := filepath.Join(dir2, "somewhere.env.ts")
	if err := os.WriteFile(bpPath, []byte("export default {};\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	found2, err := DiscoverProjectManifest(dir2)
	if err != nil || found2 == nil || found2.Kind != ProjectSourceBlueprint || found2.Path != bpPath {
		t.Fatalf("somewhere.env.ts = %+v, err=%v", found2, err)
	}

	// 3. Legacy forge.toml and forge.env.ts are ignored (zero dual-read shims).
	dir3 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir3, "forge.toml"), []byte("[workspace]\nname = \"legacy\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir3, "forge.env.ts"), []byte("export default {};\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	found3, err := DiscoverProjectManifest(dir3)
	if err != nil || found3 != nil {
		t.Fatalf("legacy forge manifests should return nil, got %+v err=%v", found3, err)
	}

	// 4. Both somewhere.toml and somewhere.env.ts -> SW_CONFIG_AMBIGUOUS_PROJECT_MANIFEST.
	dir4 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir4, "somewhere.toml"), []byte("[workspace]\nname = \"a\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir4, "somewhere.env.ts"), []byte("export default {};\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DiscoverProjectManifest(dir4); err == nil || !strings.Contains(err.Error(), ReasonAmbiguousProjectManifest) {
		t.Fatalf("expected %s, got %v", ReasonAmbiguousProjectManifest, err)
	}
}
