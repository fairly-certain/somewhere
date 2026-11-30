package updater

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// localBuild writes a dist directory with the given platforms and a runner
// that reports identity for its darwin-arm64 binary.
func localBuild(t *testing.T, commit string, platforms ...string) (string, *runner.Keyed) {
	t.Helper()
	dist := t.TempDir()
	for _, platform := range platforms {
		path := filepath.Join(dist, platform, "somewhere")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(platform), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	identity := `{"product":"somewhere","command":"somewhere","version":"dev","commit":"` + commit + `","os":"darwin","arch":"arm64"}`
	return dist, &runner.Keyed{Replies: map[string]runner.KeyedReply{filepath.Join(dist, "darwin-arm64", "somewhere") + " version": runner.Stdout(identity)}}
}

func localManager(home string, keyed *runner.Keyed) *Manager {
	manager := fixtureManager(home, "v1.0.0")
	manager.Runner = keyed
	manager.Now = func() time.Time { return time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC) }
	manager.BinaryRevision = func(string) (string, error) { return "", nil }
	return manager
}

func TestInstallLocalActivatesADevBuildThatReleasesAndRollbackAccept(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	release, signer := fixtureManagerWithSigner(home, "v1.0.0")
	if _, err := release.Install(context.Background(), "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	dist, keyed := localBuild(t, "2ca1af9", "darwin-arm64", "linux-arm64")
	// Add a Rust swd binary in dist to verify it is staged without calling Go FileRevision.
	if err := os.WriteFile(filepath.Join(dist, "darwin-arm64", "swd"), []byte("rust-swd-elf-or-macho"), 0o755); err != nil {
		t.Fatal(err)
	}
	manager := localManager(home, keyed)
	manager.BinaryRevision = func(path string) (string, error) {
		if filepath.Base(path) == "swd" {
			t.Fatalf("sameCommit must not inspect Rust binary %s", path)
		}
		return "", nil
	}
	result, err := manager.InstallLocal(context.Background(), dist)
	if err != nil || result.Version != "dev-20261011T120000Z-2ca1af9" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	assertLink(t, currentLink(manager.installRoot()), result.ReleaseDir)
	assertLink(t, manager.activePath(), filepath.Join(currentLink(manager.installRoot()), "darwin-arm64", "somewhere"))
	if _, err := os.Stat(filepath.Join(result.ReleaseDir, "linux-arm64", "somewhere")); err != nil {
		t.Fatalf("guest companion not installed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(result.ReleaseDir, "darwin-arm64", "swd")); err != nil {
		t.Fatalf("swd binary not installed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(result.ReleaseDir, "linux-amd64")); !os.IsNotExist(err) {
		t.Fatal("a platform absent from the build must not appear")
	}
	// The dev link is trusted: a later release installs over it, and rollback returns to it.
	release.Source = fixtureManifestSource{version: "v1.1.0", signer: signer}
	if _, err := release.Install(context.Background(), "v1.1.0"); err != nil {
		t.Fatalf("release over a dev install: %v", err)
	}
	back, err := release.Rollback()
	if err != nil || back.Version != result.Version {
		t.Fatalf("rollback=%+v err=%v", back, err)
	}
}

func TestInstallLocalRefusesBuildsItCannotTrust(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		commit    string
		platforms []string
		want      string
	}{
		{"no host binary", "2ca1af9", []string{"linux-arm64"}, "has no darwin-arm64/somewhere"},
		{"dirty commit", "2ca1af9-dirty", []string{"darwin-arm64"}, "is not a plain Git commit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dist, keyed := localBuild(t, tc.commit, tc.platforms...)
			_, err := localManager(t.TempDir(), keyed).InstallLocal(context.Background(), dist)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	dist, _ := localBuild(t, "2ca1af9", "darwin-arm64")
	other := &runner.Keyed{Replies: map[string]runner.KeyedReply{filepath.Join(dist, "darwin-arm64", "somewhere") + " version": runner.Stdout(`{"product":"other","command":"forge","os":"darwin","arch":"arm64","commit":"2ca1af9"}`)}}
	if _, err := localManager(t.TempDir(), other).InstallLocal(context.Background(), dist); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_IDENTITY_MISMATCH") {
		t.Fatalf("foreign binary: %v", err)
	}
}

// TestInstallLocalRefusesCompanionsFromAnotherCommit pins that every Go binary in
// the build directory must come from the commit the install is named after: a
// stale linux build left in dist/ would otherwise reach machines through
// sync-cli under the wrong name. A binary that recorded no revision is
// accepted, since nothing contradicts it.
func TestInstallLocalRefusesCompanionsFromAnotherCommit(t *testing.T) {
	t.Parallel()
	dist, keyed := localBuild(t, "2ca1af9", "darwin-arm64", "linux-arm64", "linux-amd64")
	revisions := map[string]string{
		"darwin-arm64": "2ca1af9e0b0d4b0c8a1f0c3d2e1f00112233aabb",
		"linux-arm64":  "2ca1af9e0b0d4b0c8a1f0c3d2e1f00112233aabb",
		"linux-amd64":  "",
	}
	manager := localManager(t.TempDir(), keyed)
	manager.BinaryRevision = func(path string) (string, error) {
		return revisions[filepath.Base(filepath.Dir(path))], nil
	}
	if _, err := manager.InstallLocal(context.Background(), dist); err != nil {
		t.Fatalf("matching and unrecorded revisions: %v", err)
	}
	revisions["linux-amd64"] = "91a5eb5ba410f7719b84d1824afa8be5fd62178d"
	home := t.TempDir()
	manager = localManager(home, keyed)
	manager.BinaryRevision = func(path string) (string, error) {
		return revisions[filepath.Base(filepath.Dir(path))], nil
	}
	_, err := manager.InstallLocal(context.Background(), dist)
	if err == nil || !strings.Contains(err.Error(), "linux-amd64/somewhere was built from 91a5eb5ba410, not 2ca1af9") {
		t.Fatalf("stale companion: %v", err)
	}
	if _, err := os.Stat(releasesDir(manager.installRoot())); !os.IsNotExist(err) {
		t.Fatal("a refused build must install nothing")
	}
}

func TestTrustedLinkAcceptsOnlyManagedNames(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for name, trusted := range map[string]bool{"v1.0.0": true, "dev-20261011T120000Z-2ca1af9": true, "dev-20261005T083222Z-linux-workbench": false, "latest": false} {
		target := filepath.Join(root, "versions", name, "darwin-arm64", "forge")
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(t.TempDir(), "forge")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := trustedLink(link, root, "darwin-arm64"); (err == nil) != trusted {
			t.Fatalf("%s: err=%v", name, err)
		}
	}
}
