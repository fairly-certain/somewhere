package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

func testHex64(ch string) string {
	return strings.Repeat(ch, 64)
}

func errorCodeOf(err error) string {
	var typed *clierror.Error
	if errors.As(err, &typed) {
		return typed.Code
	}
	return ""
}

func TestBundlesLockRoundtripCanonicalAndOmitsEmptyOptionals(t *testing.T) {
	lock := BundlesLock{
		SchemaVersion: 1,
		Bundles: map[string]LockedBundle{
			"zeta": {
				Version:          "0.2.0",
				Platform:         "linux/amd64",
				Trust:            "untrusted",
				BundleGeneration: "sha256:" + testHex64("a"),
				ManifestDigest:   "sha256:" + testHex64("b"),
				SchemasDigest:    "sha256:" + testHex64("c"),
				ExecutableSHA256: testHex64("d"),
			},
			"alpha": {
				Version:           "1.0.0",
				Registry:          "ghcr",
				Reference:         "ghcr.io/forge/bundles/alpha:1.0.0",
				Platform:          "linux/amd64",
				Trust:             "trusted",
				Signer:            "release@fairlycertain.dev",
				BundleGeneration:  "sha256:" + testHex64("1"),
				ManifestDigest:    "sha256:" + testHex64("2"),
				SchemasDigest:     "sha256:" + testHex64("3"),
				ExecutableSHA256:  testHex64("4"),
				ConformanceDigest: "sha256:" + testHex64("5"),
			},
		},
	}

	encoded, err := lock.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	if !strings.HasSuffix(text, "\n") || strings.HasSuffix(text, "\n\n") {
		t.Fatalf("canonical JSON must end with a single newline: %q", text)
	}
	alphaPos := strings.Index(text, `"alpha"`)
	zetaPos := strings.Index(text, `"zeta"`)
	if alphaPos < 0 || zetaPos < 0 || alphaPos >= zetaPos {
		t.Fatalf("bundle keys not sorted in canonical JSON:\n%s", text)
	}
	zetaSlice := text[zetaPos:]
	for _, omitted := range []string{`"registry"`, `"reference"`, `"signer"`, `"conformance_digest"`} {
		if strings.Contains(zetaSlice, omitted) {
			t.Fatalf("optional field %s was not omitted on zeta:\n%s", omitted, zetaSlice)
		}
	}

	decoded, err := ParseBundlesLock(encoded)
	if err != nil {
		t.Fatal(err)
	}
	reencoded, err := decoded.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if string(reencoded) != text {
		t.Fatalf("roundtrip mismatch:\ngot:\n%s\nwant:\n%s", reencoded, text)
	}
}

func TestBundlesLockRejectsMalformedDigestsAndSchemaVersions(t *testing.T) {
	good := LockedBundle{
		Version:          "0.1.0",
		Platform:         "linux/amd64",
		Trust:            "trusted",
		BundleGeneration: "sha256:" + testHex64("1"),
		ManifestDigest:   "sha256:" + testHex64("2"),
		SchemasDigest:    "sha256:" + testHex64("3"),
		ExecutableSHA256: testHex64("4"),
	}
	badCases := []LockedBundle{
		func() LockedBundle { b := good; b.BundleGeneration = "sha256:not-hex"; return b }(),
		func() LockedBundle { b := good; b.ManifestDigest = testHex64("2"); return b }(),
		func() LockedBundle { b := good; b.ExecutableSHA256 = "sha256:" + testHex64("4"); return b }(),
		func() LockedBundle { b := good; b.ConformanceDigest = "sha256:ABCD"; return b }(),
		func() LockedBundle { b := good; b.Trust = "root"; return b }(),
		func() LockedBundle { b := good; b.Version = ""; return b }(),
		func() LockedBundle { b := good; b.Platform = ""; return b }(),
	}
	for i, bad := range badCases {
		lock := NewBundlesLock()
		lock.Bundles["forge-doctor"] = bad
		_, err := lock.CanonicalJSON()
		if errorCodeOf(err) != "SW_CONFIG_VALIDATION_FAILED" {
			t.Fatalf("case %d: err=%v, want SW_CONFIG_VALIDATION_FAILED", i, err)
		}
	}

	if _, err := ParseBundlesLock([]byte(`{"schema_version": 2, "bundles": {}}`)); errorCodeOf(err) != "SW_CONFIG_VALIDATION_FAILED" {
		t.Fatalf("schema_version 2 err=%v, want SW_CONFIG_VALIDATION_FAILED", err)
	}
	if _, err := ParseBundlesLock([]byte(`{"schema_version": 1, "bundles": {}, "extra": true}`)); errorCodeOf(err) != "SW_CONFIG_VALIDATION_FAILED" {
		t.Fatalf("unknown field err=%v, want SW_CONFIG_VALIDATION_FAILED", err)
	}
}

func TestBundlesLockWriteAndReadAtomic(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "forge.yaml")
	lockPath := BundlesLockPathBeside(cfgPath)
	if lockPath != filepath.Join(dir, "bundles.lock") {
		t.Fatalf("BundlesLockPathBeside = %q", lockPath)
	}
	lock := NewBundlesLock()
	lock.Bundles["forge-doctor"] = LockedBundle{
		Version:          "0.2.0",
		Registry:         "ghcr",
		Reference:        "ghcr.io/forge/bundles/forge-doctor:0.2.0",
		Platform:         "linux/amd64",
		Trust:            "trusted",
		Signer:           "release@fairlycertain.dev",
		BundleGeneration: "sha256:" + testHex64("a"),
		ManifestDigest:   "sha256:" + testHex64("b"),
		SchemasDigest:    "sha256:" + testHex64("c"),
		ExecutableSHA256: testHex64("d"),
	}
	if err := WriteBundlesLock(lockPath, lock); err != nil {
		t.Fatal(err)
	}
	readBack, err := ReadBundlesLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if readBack.Bundles["forge-doctor"].Signer != "release@fairlycertain.dev" {
		t.Fatalf("readBack = %+v", readBack)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "bundles.lock" {
		t.Fatalf("unexpected directory entries: %v %v", entries, err)
	}
}
