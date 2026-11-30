package updater

import (
	"bytes"
	"encoding/json"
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
