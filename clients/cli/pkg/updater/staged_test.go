package updater

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// unreachableSource fails every resolve and download, so a test proves nothing was fetched.
type unreachableSource struct{}

func (unreachableSource) Resolve(context.Context, string) (Release, error) {
	return Release{}, errors.New("SW_UPDATE_DOWNLOAD_FAILED: this test downloads nothing")
}

func (unreachableSource) Download(context.Context, Release, string) error {
	return errors.New("SW_UPDATE_DOWNLOAD_FAILED: this test downloads nothing")
}

const wrongDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// swd's live convergence stages a release pinned to its digest, then activates exactly that
// directory later: a wrong pin refuses before anything changes, the right one activates the
// committed release with nothing resolved or downloaded, and a path outside releases/ is
// refused.
func TestStagedActivatesTheCommittedReleaseOnlyWhenItsDigestIsPinned(t *testing.T) {
	t.Parallel()
	f := newStageFixture(t)
	if _, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", StageOnly: true, ExpectManifestDigest: wrongDigest}); err == nil ||
		!strings.Contains(err.Error(), "SW_UPDATE_DIGEST_MISMATCH") {
		t.Fatalf("a stage pinned to another digest: %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(releasesDir(f.mgr.installRoot()), "v1.1.0-*")); len(matches) != 0 {
		t.Fatalf("a refused stage committed %v", matches)
	}
	staged, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", StageOnly: true, Channel: ChannelStable})
	if err != nil || !staged.Staged {
		t.Fatalf("%+v %v", staged, err)
	}
	if _, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", StageOnly: true, Channel: ChannelBeta}); err == nil ||
		!strings.Contains(err.Error(), "SW_UPDATE_CHANNEL_MISMATCH") {
		t.Fatalf("a stage for another channel: %v", err)
	}

	f.mgr.Source = unreachableSource{}
	for _, refused := range []struct {
		opts InstallOptions
		want string
	}{
		{InstallOptions{Staged: staged.ReleaseDir, ExpectManifestDigest: wrongDigest}, "SW_UPDATE_DIGEST_MISMATCH"},
		{InstallOptions{Staged: staged.ReleaseDir, Version: "v1.2.0"}, "SW_UPDATE_MANIFEST_INVALID"},
		{InstallOptions{Staged: staged.ReleaseDir, Channel: ChannelCanary}, "SW_UPDATE_CHANNEL_MISMATCH"},
		{InstallOptions{Staged: t.TempDir()}, "SW_UPDATE_STAGED_INVALID"},
	} {
		if _, err := f.mgr.InstallWithOptions(context.Background(), refused.opts); err == nil || !strings.Contains(err.Error(), refused.want) {
			t.Fatalf("%+v: %v, want %s", refused.opts, err, refused.want)
		}
		assertLink(t, currentLink(f.mgr.installRoot()), f.first.ReleaseDir)
	}

	applied, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{
		Staged: staged.ReleaseDir, ExpectManifestDigest: staged.ManifestDigest, Version: "v1.1.0", Channel: ChannelStable,
	})
	if err != nil || applied.Staged || applied.ReleaseDir != staged.ReleaseDir || applied.ManifestDigest != staged.ManifestDigest {
		t.Fatalf("%+v %v", applied, err)
	}
	assertLink(t, currentLink(f.mgr.installRoot()), staged.ReleaseDir)
}

// A staged directory whose component no longer matches its signed manifest is refused
// before it becomes current.
func TestStagedRefusesATamperedRelease(t *testing.T) {
	t.Parallel()
	f := newStageFixture(t)
	staged, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", StageOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(staged.ReleaseDir, "linux-amd64", "somewhere")
	if err := os.Chmod(binary, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, []byte("tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.mgr.Source = unreachableSource{}
	if _, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Staged: staged.ReleaseDir, ExpectManifestDigest: staged.ManifestDigest}); err == nil ||
		!strings.Contains(err.Error(), "SW_UPDATE_INSTALLED_MISMATCH") {
		t.Fatalf("a tampered staged release: %v", err)
	}
	assertLink(t, currentLink(f.mgr.installRoot()), f.first.ReleaseDir)
}
