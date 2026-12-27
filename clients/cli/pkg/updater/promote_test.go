package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeCanaryRelease builds a release-assets directory and its canary manifest.
func writeCanaryRelease(t *testing.T) (dir, manifestPath string) {
	t.Helper()
	dir = t.TempDir()
	for _, name := range []string{"somewhere", "swd"} {
		if err := writeComponentArchive(filepath.Join(dir, componentArchiveName(name, "linux-amd64")), name, []byte("binary of "+name)); err != nil {
			t.Fatal(err)
		}
	}
	manifestPath = filepath.Join(dir, ManifestFilename)
	if _, _, err := WriteReleaseManifest(WriteManifestOptions{
		Dir: dir, Layout: "release-assets", Version: "v1.3.0-canary.7.abcdef1", Channel: ChannelCanary,
		Commit: "abcdef1", BuildDate: "2026-11-25T21:00:00Z", Out: manifestPath,
	}); err != nil {
		t.Fatal(err)
	}
	return dir, manifestPath
}

func TestPromoteManifestChangesOnlyVersionAndChannel(t *testing.T) {
	t.Parallel()
	dir, in := writeCanaryRelease(t)
	// A field this build does not model must survive the promotion.
	raw, err := os.ReadFile(in)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	generic["future_field"] = map[string]any{"kept": json.Number("12345678901234567890")}
	withFuture, _ := json.Marshal(generic)
	if err := os.WriteFile(in, withFuture, 0o600); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(t.TempDir(), "nested", "release-manifest.json")
	promoted, digest, err := PromoteManifest(PromoteOptions{In: in, Dir: dir, Version: "v1.3.0-beta.1", Channel: ChannelBeta, Out: out})
	if err != nil {
		t.Fatal(err)
	}
	if promoted.Version != "v1.3.0-beta.1" || promoted.Channel != ChannelBeta || !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("%+v %s", promoted, digest)
	}
	written, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	canonical, _, _, err := CanonicalizeManifest(written)
	if err != nil || !bytes.Equal(canonical, written) {
		t.Fatalf("output is not RFC 8785 canonical JSON: %v", err)
	}
	var before, after map[string]any
	_ = json.Unmarshal(withFuture, &before)
	_ = json.Unmarshal(written, &after)
	for key := range before {
		if key == "version" || key == "channel" {
			continue
		}
		b, _ := json.Marshal(before[key])
		a, _ := json.Marshal(after[key])
		if !bytes.Equal(a, b) {
			t.Errorf("field %q changed by promotion:\n%s\n%s", key, b, a)
		}
	}
	if len(after) != len(before) {
		t.Errorf("fields were added or dropped: %d -> %d", len(before), len(after))
	}
	// Beta to stable on the output, with the same assets.
	stable, _, err := PromoteManifest(PromoteOptions{In: out, Dir: dir, Version: "v1.3.0", Channel: ChannelStable, Out: filepath.Join(t.TempDir(), "m.json")})
	if err != nil || stable.BuildVersion != "v1.3.0-canary.7.abcdef1" {
		t.Fatalf("beta to stable retained build version %q: %v", stable.BuildVersion, err)
	}
}

func TestPromoteManifestRefusesTamperedAssetsAndBadTargets(t *testing.T) {
	t.Parallel()
	dir, in := writeCanaryRelease(t)
	out := filepath.Join(t.TempDir(), "out.json")
	promote := func(version, channel string) error {
		_, _, err := PromoteManifest(PromoteOptions{In: in, Dir: dir, Version: version, Channel: channel, Out: out})
		return err
	}
	for name, c := range map[string][2]string{
		"beta version for stable":  {"v1.3.0-beta.1", ChannelStable},
		"stable version for beta":  {"v1.3.0", ChannelBeta},
		"canary is not a target":   {"v1.3.0-canary.8.abcdef1", ChannelCanary},
		"local is not a target":    {"dev-20261008T212116Z-99e13f0", ChannelLocal},
		"empty channel":            {"v1.3.0", ""},
		"leading zero beta number": {"v1.3.0-beta.01", ChannelBeta},
	} {
		if err := promote(c[0], c[1]); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a refused promotion wrote an output")
	}

	// Tampering with an archive is caught by its digest; a re-packed archive whose
	// binary changed but whose digest was fixed up in the manifest is caught by the binary.
	archive := filepath.Join(dir, componentArchiveName("swd", "linux-amd64"))
	if err := writeComponentArchive(archive, "swd", []byte("tampered")); err != nil {
		t.Fatal(err)
	}
	if err := promote("v1.3.0-beta.1", ChannelBeta); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_CHECKSUM_MISMATCH") {
		t.Fatalf("tampered archive promoted: %v", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a refused promotion wrote an output")
	}
	if err := os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	if err := promote("v1.3.0-beta.1", ChannelBeta); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_ASSET_MISSING") {
		t.Fatalf("missing archive promoted: %v", err)
	}
}

func TestPromoteManifestRefusesLocalAndDownwardPromotions(t *testing.T) {
	t.Parallel()
	dir, in := writeCanaryRelease(t)
	stable := filepath.Join(t.TempDir(), "stable.json")
	if _, _, err := PromoteManifest(PromoteOptions{In: in, Dir: dir, Version: "v1.3.0", Channel: ChannelStable, Out: stable}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PromoteManifest(PromoteOptions{In: stable, Dir: dir, Version: "v1.3.1-beta.1", Channel: ChannelBeta, Out: filepath.Join(t.TempDir(), "x.json")}); err == nil {
		t.Fatal("a stable release was promoted down to beta")
	}
	if _, _, err := PromoteManifest(PromoteOptions{In: stable, Dir: dir, Version: "v1.3.1", Channel: ChannelStable, Out: filepath.Join(t.TempDir(), "x.json")}); err == nil {
		t.Fatal("a stable release was promoted to stable again")
	}
}

func writeBundleArchive(path, bundleID, bundleVersion string, exeBytes []byte) error {
	manifest := []byte(`{"bundle":"` + bundleID + `","version":"` + bundleVersion + `"}`)
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(file)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o644, Size: int64(len(manifest))}); err != nil {
		return err
	}
	if _, err := tw.Write(manifest); err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: bundleID, Mode: 0o755, Size: int64(len(exeBytes))}); err != nil {
		return err
	}
	if _, err := tw.Write(exeBytes); err != nil {
		return err
	}
	return errors.Join(tw.Close(), gz.Close(), file.Close())
}

func TestPromoteManifestEndToEndHostAndBundleParity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, platform := range []string{"linux-amd64", "darwin-arm64"} {
		for _, comp := range []string{"somewhere", "swd"} {
			if err := writeComponentArchive(filepath.Join(dir, componentArchiveName(comp, platform)), comp, []byte("host-"+comp+"-"+platform)); err != nil {
				t.Fatal(err)
			}
		}
		for _, bundleID := range []string{"sw-kind-boat", "sw-kind-daytona", "sw-kind-modal"} {
			archiveName := componentArchiveName(bundleID, platform)
			if err := writeBundleArchive(filepath.Join(dir, archiveName), bundleID, "0.1.0", []byte("bundle-"+bundleID+"-"+platform)); err != nil {
				t.Fatal(err)
			}
		}
	}

	canaryPath := filepath.Join(dir, ManifestFilename)
	canary, _, err := WriteReleaseManifest(WriteManifestOptions{
		Dir: dir, Layout: "release-assets", Version: "v1.4.0-canary.3.deadbeef1", Channel: ChannelCanary,
		Commit: "deadbeef1", BuildDate: "2026-12-27T03:00:00Z", Out: canaryPath,
	})
	if err != nil {
		t.Fatalf("WriteReleaseManifest: %v", err)
	}
	if len(canary.Platforms["linux-amd64"].Bundles) != 3 || len(canary.Platforms["darwin-arm64"].Bundles) != 3 {
		t.Fatalf("expected 3 bundles per platform, got linux=%d darwin=%d", len(canary.Platforms["linux-amd64"].Bundles), len(canary.Platforms["darwin-arm64"].Bundles))
	}

	betaPath := filepath.Join(t.TempDir(), ManifestFilename)
	beta, _, err := PromoteManifest(PromoteOptions{
		In: canaryPath, Dir: dir, Version: "v1.4.0-beta.1", Channel: ChannelBeta, Out: betaPath,
	})
	if err != nil {
		t.Fatalf("canary -> beta promotion failed: %v", err)
	}
	stablePath := filepath.Join(t.TempDir(), ManifestFilename)
	stable, _, err := PromoteManifest(PromoteOptions{
		In: betaPath, Dir: dir, Version: "v1.4.0", Channel: ChannelStable, Out: stablePath,
	})
	if err != nil {
		t.Fatalf("beta -> stable promotion failed: %v", err)
	}

	for _, platform := range []string{"linux-amd64", "darwin-arm64"} {
		for compName, want := range canary.Platforms[platform].Components {
			if got := beta.Platforms[platform].Components[compName]; got.ArchiveSHA256 != want.ArchiveSHA256 || got.BinarySHA256 != want.BinarySHA256 {
				t.Fatalf("beta component %s/%s digest mismatch", platform, compName)
			}
			if got := stable.Platforms[platform].Components[compName]; got.ArchiveSHA256 != want.ArchiveSHA256 || got.BinarySHA256 != want.BinarySHA256 {
				t.Fatalf("stable component %s/%s digest mismatch", platform, compName)
			}
		}
		for _, bundleID := range []string{"sw-kind-boat", "sw-kind-daytona", "sw-kind-modal"} {
			want := canary.Platforms[platform].Bundles[bundleID]
			if want.ArchiveSHA256 == "" || want.Size <= 0 {
				t.Fatalf("missing bundle metadata for %s/%s: %+v", platform, bundleID, want)
			}
			if got := beta.Platforms[platform].Bundles[bundleID]; got != want {
				t.Fatalf("beta bundle %s/%s changed: want %+v, got %+v", platform, bundleID, want, got)
			}
			if got := stable.Platforms[platform].Bundles[bundleID]; got != want {
				t.Fatalf("stable bundle %s/%s changed: want %+v, got %+v", platform, bundleID, want, got)
			}
		}
	}

	// Flip 1 byte in a bundle archive (keeping exact same file size) and verify promotion fails.
	tamperedArchive := filepath.Join(dir, componentArchiveName("sw-kind-boat", "linux-amd64"))
	raw, err := os.ReadFile(tamperedArchive)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0x01
	if err := os.WriteFile(tamperedArchive, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PromoteManifest(PromoteOptions{
		In: canaryPath, Dir: dir, Version: "v1.4.0-beta.2", Channel: ChannelBeta, Out: filepath.Join(t.TempDir(), "should-not-exist.json"),
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_CHECKSUM_MISMATCH") {
		t.Fatalf("1-byte tampered bundle archive was not rejected: %v", err)
	}

	// Remove the bundle archive and verify promotion fails with SW_UPDATE_ASSET_MISSING.
	if err := os.Remove(tamperedArchive); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PromoteManifest(PromoteOptions{
		In: canaryPath, Dir: dir, Version: "v1.4.0-beta.2", Channel: ChannelBeta, Out: filepath.Join(t.TempDir(), "should-not-exist.json"),
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_ASSET_MISSING") {
		t.Fatalf("missing bundle archive was not rejected: %v", err)
	}
}

func TestPromoteManifestRejectsIncompleteOrSymlinkBundle(t *testing.T) {
	t.Parallel()
	dir, canaryPath := writeCanaryRelease(t)
	raw, err := os.ReadFile(canaryPath)
	if err != nil {
		t.Fatal(err)
	}

	// Bundle entry missing archive, archive_sha256, and size must fail promotion.
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	plat := obj["platforms"].(map[string]any)["linux-amd64"].(map[string]any)
	plat["bundles"] = map[string]any{
		"sw-kind-modal": map[string]any{
			"bundle":  "sw-kind-modal",
			"version": "0.1.0",
			"digest":  "sha256:" + strings.Repeat("a", 64),
		},
	}
	incompletePath := filepath.Join(dir, "incomplete-manifest.json")
	incompleteRaw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(incompletePath, incompleteRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PromoteManifest(PromoteOptions{
		In: incompletePath, Dir: dir, Version: "v1.3.0-beta.1", Channel: ChannelBeta, Out: filepath.Join(t.TempDir(), "out.json"),
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_PROMOTE_INVALID") {
		t.Fatalf("bundle entry missing archive metadata was accepted: %v", err)
	}

	// Bundle entry with valid archive/hash but size == 0 must fail promotion.
	archiveName := componentArchiveName("sw-kind-modal", "linux-amd64")
	archivePath := filepath.Join(dir, archiveName)
	if err := writeBundleArchive(archivePath, "sw-kind-modal", "0.1.0", []byte("bundle-bin")); err != nil {
		t.Fatal(err)
	}
	archiveBytes, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	plat["bundles"] = map[string]any{
		"sw-kind-modal": map[string]any{
			"bundle":         "sw-kind-modal",
			"version":        "0.1.0",
			"digest":         "sha256:" + strings.Repeat("a", 64),
			"archive":        archiveName,
			"archive_sha256": "sha256:" + sha256BytesHex(archiveBytes),
			"size":           0,
		},
	}
	zeroSizePath := filepath.Join(dir, "zero-size-manifest.json")
	zeroSizeRaw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zeroSizePath, zeroSizeRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PromoteManifest(PromoteOptions{
		In: zeroSizePath, Dir: dir, Version: "v1.3.0-beta.1", Channel: ChannelBeta, Out: filepath.Join(t.TempDir(), "out.json"),
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_MANIFEST_INVALID") {
		t.Fatalf("bundle entry with size=0 was accepted: %v", err)
	}

	// Bundle archive replaced with a symlink must fail promotion with SW_UPDATE_PROMOTE_INVALID.
	plat["bundles"].(map[string]any)["sw-kind-modal"].(map[string]any)["size"] = len(archiveBytes)
	validBundlePath := filepath.Join(dir, "valid-bundle-manifest.json")
	validBundleRaw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(validBundlePath, validBundleRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(dir, "real-modal.tar.gz")
	if err := os.Rename(archivePath, targetFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetFile, archivePath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PromoteManifest(PromoteOptions{
		In: validBundlePath, Dir: dir, Version: "v1.3.0-beta.1", Channel: ChannelBeta, Out: filepath.Join(t.TempDir(), "out.json"),
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_PROMOTE_INVALID") {
		t.Fatalf("symlink bundle archive was accepted: %v", err)
	}
}
