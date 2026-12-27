package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// GitHubSource downloads private release assets through an authenticated GitHub CLI. It is
// the opt-in alternative to HTTPSReleaseSource; a pre-release is accepted, as the channel
// decides which versions an install may name.
type GitHubSource struct {
	Runner     runner.Runner
	Repository string
}

// ManifestSource is an optional extension of Source allowing two-phase download:
// manifest + signature first (so signature verification precedes binary downloads),
// followed by the platform component archives.
type ManifestSource interface {
	DownloadManifest(context.Context, Release, string) error
	DownloadComponents(context.Context, Release, ReleaseManifest, string) error
}

func (s *GitHubSource) Resolve(ctx context.Context, requested string) (Release, error) {
	if err := s.authenticate(ctx); err != nil {
		return Release{}, err
	}
	args := []string{"release", "view"}
	if requested != "" {
		args = append(args, requested)
	}
	args = append(args, "--repo", s.Repository, "--json", "tagName,isDraft")
	result, err := s.Runner.Run(ctx, runner.Command{Name: "gh", Args: args})
	if err != nil {
		return Release{}, clierror.New("SW_UPDATE_RELEASE_UNAVAILABLE", "cannot resolve GitHub release").WithCause(commandFailure(err, result.Stderr))
	}
	var payload struct {
		TagName string `json:"tagName"`
		Draft   bool   `json:"isDraft"`
	}
	if err := json.Unmarshal(result.Stdout, &payload); err != nil {
		return Release{}, clierror.New("SW_UPDATE_RELEASE_INVALID", "GitHub returned invalid release metadata").WithCause(err)
	}
	if payload.TagName == "" || payload.Draft {
		return Release{}, clierror.New("SW_UPDATE_RELEASE_INVALID", "selected release is not a published release")
	}
	if requested != "" && payload.TagName != requested {
		return Release{}, clierror.New("SW_UPDATE_RELEASE_MISMATCH", "GitHub resolved a different release than requested")
	}
	return Release{Version: payload.TagName}, nil
}

// DownloadManifest fetches release-manifest.json and release-manifest.sig.
func (s *GitHubSource) DownloadManifest(ctx context.Context, release Release, directory string) error {
	args := []string{
		"release", "download", release.Version,
		"--repo", s.Repository,
		"--dir", directory,
		"--clobber",
		"--pattern", ManifestFilename,
		"--pattern", ManifestSignatureFilename,
	}
	result, err := s.Runner.Run(ctx, runner.Command{Name: "gh", Args: args})
	if err != nil {
		return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", "cannot download release manifest").WithCause(commandFailure(err, result.Stderr))
	}
	return nil
}

// DownloadComponents fetches every component archive listed in manifest.
func (s *GitHubSource) DownloadComponents(ctx context.Context, release Release, manifest ReleaseManifest, directory string) error {
	seen := make(map[string]struct{})
	args := []string{"release", "download", release.Version, "--repo", s.Repository, "--dir", directory, "--clobber"}
	for _, platform := range platforms {
		plat, ok := manifest.Platforms[platform]
		if !ok {
			continue
		}
		for _, comp := range plat.Components {
			if comp.Archive == "" {
				continue
			}
			if _, dup := seen[comp.Archive]; dup {
				continue
			}
			seen[comp.Archive] = struct{}{}
			args = append(args, "--pattern", comp.Archive)
		}
		for _, bundle := range plat.Bundles {
			if bundle.Archive == "" {
				continue
			}
			if _, dup := seen[bundle.Archive]; dup {
				continue
			}
			seen[bundle.Archive] = struct{}{}
			args = append(args, "--pattern", bundle.Archive)
		}
	}
	if len(seen) == 0 {
		return nil
	}
	result, err := s.Runner.Run(ctx, runner.Command{Name: "gh", Args: args})
	if err != nil {
		return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", "cannot download release assets").WithCause(commandFailure(err, result.Stderr))
	}
	return nil
}

// Download fetches the manifest, signature, and all canonical component archives.
func (s *GitHubSource) Download(ctx context.Context, release Release, directory string) error {
	args := []string{
		"release", "download", release.Version,
		"--repo", s.Repository,
		"--dir", directory,
		"--clobber",
		"--pattern", ManifestFilename,
		"--pattern", ManifestSignatureFilename,
	}
	for _, platform := range platforms {
		for _, spec := range HostComponents(platform) {
			args = append(args, "--pattern", componentArchiveName(spec.Name, platform))
		}
	}
	result, err := s.Runner.Run(ctx, runner.Command{Name: "gh", Args: args})
	if err != nil {
		return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", "cannot download release assets").WithCause(commandFailure(err, result.Stderr))
	}
	return nil
}

func (s *GitHubSource) authenticate(ctx context.Context) error {
	result, err := s.Runner.Run(ctx, runner.Command{Name: "gh", Args: []string{"auth", "status", "--hostname", "github.com"}})
	if err != nil {
		return clierror.New("SW_GITHUB_AUTH_REQUIRED", "GitHub CLI authentication is required").
			WithHint("Run gh auth login --hostname github.com").WithCause(commandFailure(err, result.Stderr))
	}
	return nil
}

func commandFailure(err error, stderr []byte) error {
	detail := strings.TrimSpace(string(stderr))
	if detail == "" {
		return err
	}
	return fmt.Errorf("%w: %s", err, detail)
}
