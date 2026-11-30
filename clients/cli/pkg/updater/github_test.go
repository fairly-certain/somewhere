package updater

import (
	"context"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestGitHubSourceUsesAuthenticatedPrivateRelease(t *testing.T) {
	t.Parallel()
	fake := &runner.Fake{Responses: []runner.FakeResult{
		{},
		{Result: runner.Result{Stdout: []byte(`{"tagName":"v1.2.3","isDraft":false}`)}},
	}}
	source := GitHubSource{Runner: fake, Repository: "owner/private"}
	release, err := source.Resolve(context.Background(), "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if release.Version != "v1.2.3" {
		t.Fatalf("version = %q", release.Version)
	}
	calls, _ := fake.Snapshot()
	if len(calls) != 2 || calls[0].Name != "gh" || calls[0].Args[0] != "auth" {
		t.Fatalf("unexpected authentication call: %#v", calls)
	}
}

func TestGitHubSourceRejectsUnpublishedExactRelease(t *testing.T) {
	t.Parallel()
	for name, metadata := range map[string]string{
		"draft": `{"tagName":"v1.2.3","isDraft":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := &runner.Fake{Responses: []runner.FakeResult{
				{},
				{Result: runner.Result{Stdout: []byte(metadata)}},
			}}
			source := GitHubSource{Runner: fake, Repository: "owner/private"}
			_, err := source.Resolve(context.Background(), "v1.2.3")
			if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_RELEASE_INVALID") {
				t.Fatalf("unpublished exact release accepted: %v", err)
			}
		})
	}
}

func TestGitHubSourceAcceptsAPrerelease(t *testing.T) {
	t.Parallel()
	fake := &runner.Fake{Responses: []runner.FakeResult{
		{},
		{Result: runner.Result{Stdout: []byte(`{"tagName":"v1.2.3-beta.1","isDraft":false}`)}},
	}}
	source := GitHubSource{Runner: fake, Repository: "owner/private"}
	release, err := source.Resolve(context.Background(), "v1.2.3-beta.1")
	if err != nil || release.Version != "v1.2.3-beta.1" {
		t.Fatalf("pre-release rejected: %v %v", release, err)
	}
}

func TestGitHubSourceDownloadsManifestAndComponents(t *testing.T) {
	t.Parallel()
	fake := &runner.Fake{Responses: []runner.FakeResult{{}, {}}}
	source := GitHubSource{Runner: fake, Repository: "owner/private"}
	release := Release{Version: "v1.2.3"}
	if err := source.DownloadManifest(context.Background(), release, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	manifest := ReleaseManifest{
		Platforms: map[string]PlatformRelease{
			"linux-amd64": {Components: map[string]ComponentRelease{
				"somewhere": {Archive: "somewhere_linux_amd64.tar.gz"},
				"swd":       {Archive: "swd_linux_amd64.tar.gz"},
			}},
		},
	}
	if err := source.DownloadComponents(context.Background(), release, manifest, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	calls, _ := fake.Snapshot()
	if len(calls) != 2 {
		t.Fatalf("expected 2 gh calls, got %d", len(calls))
	}
	joined0 := strings.Join(calls[0].Args, " ")
	if !strings.Contains(joined0, ManifestFilename) || !strings.Contains(joined0, ManifestSignatureFilename) {
		t.Fatalf("DownloadManifest args missing manifest/sig: %q", joined0)
	}
	joined1 := strings.Join(calls[1].Args, " ")
	if !strings.Contains(joined1, "somewhere_linux_amd64.tar.gz") || !strings.Contains(joined1, "swd_linux_amd64.tar.gz") {
		t.Fatalf("DownloadComponents args missing archives: %q", joined1)
	}
}

func TestGitHubSourceDownloadFetchesManifestAndHostArchives(t *testing.T) {
	t.Parallel()
	fake := &runner.Fake{Responses: []runner.FakeResult{{}}}
	source := GitHubSource{Runner: fake, Repository: "owner/private"}
	dir := t.TempDir()
	if err := source.Download(context.Background(), Release{Version: "v1.2.3"}, dir); err != nil {
		t.Fatal(err)
	}
	calls, _ := fake.Snapshot()
	if len(calls) != 1 {
		t.Fatalf("expected 1 gh call, got %d", len(calls))
	}
	joined := strings.Join(calls[0].Args, " ")
	for _, want := range []string{"release download v1.2.3", "--repo owner/private", ManifestFilename, ManifestSignatureFilename, "somewhere_linux_amd64.tar.gz", "swd_darwin_arm64.tar.gz"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("Download args missing %q: %q", want, joined)
		}
	}
}
