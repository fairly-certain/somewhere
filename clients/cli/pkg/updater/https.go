package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

const (
	// DefaultGitHubAPI is the GitHub REST API root HTTPSReleaseSource reads releases from.
	DefaultGitHubAPI = "https://api.github.com"

	maxMetadataBytes = 8 << 20
	maxArchiveBytes  = 512 << 20
	releasePageSize  = 100
	maxReleasePages  = 5
)

// HTTPSReleaseSource resolves and downloads releases over HTTPS alone, with no gh CLI: from
// the GitHub Releases API of a public repository with no credentials, or from a generic
// HTTPS mirror that serves channels/<channel>.json beside the release files.
//
// A token (Token, or SOMEWHERE_GITHUB_TOKEN, GITHUB_TOKEN, GH_TOKEN through TokenFromEnv) is
// sent as a Bearer credential to the GitHub API host only; it is never part of an error
// message and Go drops it on a redirect to another host.
type HTTPSReleaseSource struct {
	// Repository is owner/name on GitHub; empty uses DefaultRepository.
	Repository string
	// Channel is stable, beta or canary; empty means stable. A beta channel also follows
	// stable releases and a canary channel follows beta and stable ones, so a channel
	// never trails a more conservative one.
	Channel string
	// MirrorURL, when set, replaces GitHub: an https:// root serving channels/<channel>.json.
	MirrorURL string
	// Token is an optional GitHub token for private repositories and rate limits.
	Token string
	// APIBase overrides DefaultGitHubAPI in tests.
	APIBase string
	// Client overrides the HTTP client; nil uses one with a one-minute header timeout.
	Client *http.Client
}

// TokenFromEnv returns the first token set among SOMEWHERE_GITHUB_TOKEN, GITHUB_TOKEN and
// GH_TOKEN, or "".
func TokenFromEnv(getenv func(string) string) string {
	for _, name := range []string{"SOMEWHERE_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"} {
		if value := strings.TrimSpace(getenv(name)); value != "" {
			return value
		}
	}
	return ""
}

// mirrorChannel is channels/<channel>.json on a mirror.
type mirrorChannel struct {
	Channel       string `json:"channel" yaml:"channel"`
	Version       string `json:"version" yaml:"version"`
	ManifestURL   string `json:"manifest_url" yaml:"manifest_url"`
	SignatureURL  string `json:"signature_url" yaml:"signature_url"`
	AssetsBaseURL string `json:"assets_base_url" yaml:"assets_base_url"`
}

type githubRelease struct {
	TagName    string        `json:"tag_name" yaml:"tag_name"`
	Draft      bool          `json:"draft" yaml:"draft"`
	Prerelease bool          `json:"prerelease" yaml:"prerelease"`
	Assets     []githubAsset `json:"assets" yaml:"assets"`
}

type githubAsset struct {
	Name string `json:"name" yaml:"name"`
	URL  string `json:"url" yaml:"url"`
}

func (s *HTTPSReleaseSource) channel() string {
	if s.Channel == "" {
		return ChannelStable
	}
	return s.Channel
}

func (s *HTTPSReleaseSource) repository() string {
	if s.Repository == "" {
		return DefaultRepository
	}
	return s.Repository
}

func (s *HTTPSReleaseSource) apiBase() string {
	if s.APIBase != "" {
		return strings.TrimRight(s.APIBase, "/")
	}
	return DefaultGitHubAPI
}

func (s *HTTPSReleaseSource) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	return &http.Client{Transport: &http.Transport{ResponseHeaderTimeout: time.Minute}}
}

// Resolve names the release to install: requested exactly when given, otherwise the
// highest version the channel follows.
func (s *HTTPSReleaseSource) Resolve(ctx context.Context, requested string) (Release, error) {
	switch s.channel() {
	case ChannelStable, ChannelBeta, ChannelCanary:
	default:
		return Release{}, clierror.New("SW_UPDATE_CHANNEL_INVALID", fmt.Sprintf("update channel %q is not stable, beta or canary", s.Channel))
	}
	if requested != "" && !version.IsChannelRelease(requested) {
		return Release{}, clierror.New("SW_UPDATE_RELEASE_INVALID", fmt.Sprintf("version %q is not a stable, beta or canary release", requested))
	}
	if s.MirrorURL != "" {
		return s.resolveMirror(ctx, requested)
	}
	return s.resolveGitHub(ctx, requested)
}

func (s *HTTPSReleaseSource) resolveGitHub(ctx context.Context, requested string) (Release, error) {
	if requested != "" {
		release, err := s.githubTag(ctx, requested)
		if err != nil {
			return Release{}, err
		}
		return Release{Version: release.TagName}, nil
	}
	var best string
	for page := 1; page <= maxReleasePages; page++ {
		var releases []githubRelease
		endpoint := fmt.Sprintf("%s/repos/%s/releases?per_page=%d&page=%d", s.apiBase(), s.repository(), releasePageSize, page)
		if err := s.getJSON(ctx, endpoint, true, &releases); err != nil {
			return Release{}, err
		}
		for _, candidate := range releases {
			if candidate.Draft || !s.follows(candidate.TagName) {
				continue
			}
			if best == "" {
				best = candidate.TagName
			} else if cmp, ok := version.CompareVersions(candidate.TagName, best); ok && cmp > 0 {
				best = candidate.TagName
			}
		}
		if len(releases) < releasePageSize {
			break
		}
	}
	if best == "" {
		return Release{}, clierror.New("SW_UPDATE_RELEASE_UNAVAILABLE", fmt.Sprintf("no published %s release found in %s", s.channel(), s.repository()))
	}
	return Release{Version: best}, nil
}

// follows reports whether the channel offers tag: stable follows stable releases, beta adds
// beta and canary adds canary.
func (s *HTTPSReleaseSource) follows(tag string) bool {
	switch s.channel() {
	case ChannelStable:
		return version.IsStableRelease(tag)
	case ChannelBeta:
		return version.IsStableRelease(tag) || version.IsBetaRelease(tag)
	default:
		return version.IsChannelRelease(tag)
	}
}

func (s *HTTPSReleaseSource) githubTag(ctx context.Context, tag string) (githubRelease, error) {
	var release githubRelease
	endpoint := fmt.Sprintf("%s/repos/%s/releases/tags/%s", s.apiBase(), s.repository(), url.PathEscape(tag))
	if err := s.getJSON(ctx, endpoint, true, &release); err != nil {
		return githubRelease{}, err
	}
	if release.TagName == "" || release.Draft {
		return githubRelease{}, clierror.New("SW_UPDATE_RELEASE_INVALID", "selected release is not a published release")
	}
	if release.TagName != tag {
		return githubRelease{}, clierror.New("SW_UPDATE_RELEASE_MISMATCH", "GitHub resolved a different release than requested")
	}
	return release, nil
}

func (s *HTTPSReleaseSource) mirrorRoot() (string, error) {
	parsed, err := url.Parse(s.MirrorURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return "", clierror.New("SW_UPDATE_MIRROR_INVALID", "the update mirror must be an https:// URL without credentials")
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func (s *HTTPSReleaseSource) resolveMirror(ctx context.Context, requested string) (Release, error) {
	root, err := s.mirrorRoot()
	if err != nil {
		return Release{}, err
	}
	var channel mirrorChannel
	if err := s.getJSON(ctx, root+"/channels/"+s.channel()+".json", false, &channel); err != nil {
		if requested == "" {
			return Release{}, err
		}
		channel = mirrorChannel{}
	}
	if requested == "" || channel.Version == requested {
		if channel.Version == "" || channel.ManifestURL == "" || channel.SignatureURL == "" {
			return Release{}, clierror.New("SW_UPDATE_RELEASE_INVALID", "the mirror's channel file names no release, manifest or signature")
		}
		if channel.Channel != "" && channel.Channel != s.channel() {
			return Release{}, clierror.New("SW_UPDATE_RELEASE_MISMATCH", fmt.Sprintf("the mirror served channel %q for %q", channel.Channel, s.channel()))
		}
		if !s.follows(channel.Version) {
			return Release{}, clierror.New("SW_UPDATE_RELEASE_INVALID", fmt.Sprintf("the mirror's %s channel names %q, which that channel does not follow", s.channel(), channel.Version))
		}
		return Release{Version: channel.Version, ManifestURL: channel.ManifestURL, SignatureURL: channel.SignatureURL, AssetsBaseURL: channel.AssetsBaseURL}, nil
	}
	base := root + "/releases/" + url.PathEscape(requested)
	return Release{Version: requested, ManifestURL: base + "/" + ManifestFilename, SignatureURL: base + "/" + ManifestSignatureFilename, AssetsBaseURL: base}, nil
}

// DownloadManifest fetches release-manifest.json and release-manifest.sig into directory.
func (s *HTTPSReleaseSource) DownloadManifest(ctx context.Context, release Release, directory string) error {
	if s.MirrorURL != "" {
		if err := s.fetchToFile(ctx, release.ManifestURL, false, filepath.Join(directory, ManifestFilename), maxMetadataBytes); err != nil {
			return err
		}
		return s.fetchToFile(ctx, release.SignatureURL, false, filepath.Join(directory, ManifestSignatureFilename), maxMetadataBytes)
	}
	github, err := s.githubTag(ctx, release.Version)
	if err != nil {
		return err
	}
	for _, name := range []string{ManifestFilename, ManifestSignatureFilename} {
		asset, ok := github.asset(name)
		if !ok {
			return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", fmt.Sprintf("release %s has no %s asset", release.Version, name))
		}
		if err := s.fetchToFile(ctx, asset.URL, true, filepath.Join(directory, name), maxMetadataBytes); err != nil {
			return err
		}
	}
	return nil
}

// DownloadComponents fetches every component archive the verified manifest lists.
func (s *HTTPSReleaseSource) DownloadComponents(ctx context.Context, release Release, manifest ReleaseManifest, directory string) error {
	names := archiveNames(manifest)
	if len(names) == 0 {
		return nil
	}
	var github githubRelease
	if s.MirrorURL == "" {
		var err error
		if github, err = s.githubTag(ctx, release.Version); err != nil {
			return err
		}
	}
	for _, name := range names {
		if !plainFileName(name) {
			return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", fmt.Sprintf("the manifest names an unsafe archive %q", name))
		}
		destination := filepath.Join(directory, name)
		if s.MirrorURL != "" {
			base := release.AssetsBaseURL
			if base == "" {
				return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", "the mirror names no assets_base_url for component archives")
			}
			if err := s.fetchToFile(ctx, strings.TrimRight(base, "/")+"/"+url.PathEscape(name), false, destination, maxArchiveBytes); err != nil {
				return err
			}
			continue
		}
		asset, ok := github.asset(name)
		if !ok {
			return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", fmt.Sprintf("release %s has no %s asset", release.Version, name))
		}
		if err := s.fetchToFile(ctx, asset.URL, true, destination, maxArchiveBytes); err != nil {
			return err
		}
	}
	return nil
}

// Download fetches the manifest, signature and every host archive, for callers that do not
// use the two-phase interface.
func (s *HTTPSReleaseSource) Download(ctx context.Context, release Release, directory string) error {
	if err := s.DownloadManifest(ctx, release, directory); err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(directory, ManifestFilename))) // #nosec G304 -- the update temp dir.
	if err != nil {
		return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", "cannot read the downloaded release manifest").WithCause(err)
	}
	manifest, _, _, _, err := ParseReleaseManifest(raw)
	if err != nil {
		return err
	}
	return s.DownloadComponents(ctx, release, manifest, directory)
}

func (r githubRelease) asset(name string) (githubAsset, bool) {
	for _, asset := range r.Assets {
		if asset.Name == name && asset.URL != "" {
			return asset, true
		}
	}
	return githubAsset{}, false
}

// archiveNames lists each distinct component and bundle archive of manifest, refusing any name that is
// not a plain file name.
func archiveNames(manifest ReleaseManifest) []string {
	seen := map[string]struct{}{}
	var names []string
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
			names = append(names, comp.Archive)
		}
		for _, bundle := range plat.Bundles {
			if bundle.Archive == "" {
				continue
			}
			if _, dup := seen[bundle.Archive]; dup {
				continue
			}
			seen[bundle.Archive] = struct{}{}
			names = append(names, bundle.Archive)
		}
	}
	return names
}

func plainFileName(name string) bool {
	return name != "" && name == path.Base(name) && name == filepath.Base(name) && name != "." && name != ".."
}

func (s *HTTPSReleaseSource) request(ctx context.Context, rawURL string, github bool, accept string) (*http.Response, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return nil, clierror.New("SW_UPDATE_DOWNLOAD_FAILED", "release downloads must use https:// URLs")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_DOWNLOAD_FAILED", "cannot build the release request").WithCause(err)
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "forge-updater")
	if github {
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if s.Token != "" {
			req.Header.Set("Authorization", "Bearer "+s.Token)
		}
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_RELEASE_UNAVAILABLE", "cannot reach the release server").WithCause(scrub(err, s.Token))
	}
	return resp, nil
}

// scrub removes token from an error's text, so a credential never reaches a message.
func scrub(err error, token string) error {
	if token == "" || !strings.Contains(err.Error(), token) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), token, "***"))
}

func httpFailure(resp *http.Response, what string) error {
	switch resp.StatusCode {
	case http.StatusNotFound:
		return clierror.New("SW_UPDATE_RELEASE_UNAVAILABLE", what+" was not found (HTTP 404)").
			WithHint("Check the channel and repository; a private repository needs SOMEWHERE_GITHUB_TOKEN, GITHUB_TOKEN or GH_TOKEN.")
	case http.StatusUnauthorized, http.StatusForbidden:
		return clierror.New("SW_GITHUB_AUTH_REQUIRED", fmt.Sprintf("%s was refused (HTTP %d)", what, resp.StatusCode)).
			WithHint("Set SOMEWHERE_GITHUB_TOKEN, GITHUB_TOKEN or GH_TOKEN, or wait for the GitHub rate limit to reset.")
	}
	return clierror.New("SW_UPDATE_RELEASE_UNAVAILABLE", fmt.Sprintf("%s failed (HTTP %d)", what, resp.StatusCode))
}

func (s *HTTPSReleaseSource) getJSON(ctx context.Context, rawURL string, github bool, into any) error {
	resp, err := s.request(ctx, rawURL, github, "application/json")
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return httpFailure(resp, "release metadata")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
	if err != nil {
		return clierror.New("SW_UPDATE_RELEASE_INVALID", "cannot read release metadata").WithCause(scrub(err, s.Token))
	}
	if len(data) > maxMetadataBytes {
		return clierror.New("SW_UPDATE_RELEASE_INVALID", "release metadata is too large")
	}
	if err := json.Unmarshal(data, into); err != nil {
		return clierror.New("SW_UPDATE_RELEASE_INVALID", "the release server returned invalid release metadata").WithCause(err)
	}
	return nil
}

// fetchToFile downloads rawURL to destination: small bodies through atomicfile.Write, and
// archives streamed into a fresh file of the update's own temporary directory.
func (s *HTTPSReleaseSource) fetchToFile(ctx context.Context, rawURL string, github bool, destination string, limit int64) error {
	if !plainFileName(filepath.Base(destination)) {
		return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", "refusing an unsafe release file name")
	}
	accept := "application/octet-stream"
	resp, err := s.request(ctx, rawURL, github, accept)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return httpFailure(resp, "release download "+filepath.Base(destination))
	}
	if limit <= maxMetadataBytes {
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", "cannot download "+filepath.Base(destination)).WithCause(scrub(err, s.Token))
		}
		if int64(len(data)) > limit {
			return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", filepath.Base(destination)+" is larger than allowed")
		}
		if err := atomicfile.Write(destination, data, 0o600, 0o700); err != nil {
			return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", "cannot save "+filepath.Base(destination)).WithCause(err)
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", "cannot create the download directory").WithCause(err)
	}
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- inside the update's own temporary directory.
	if err != nil {
		return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", "cannot create "+filepath.Base(destination)).WithCause(err)
	}
	n, copyErr := io.Copy(out, io.LimitReader(resp.Body, limit+1))
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", "cannot download "+filepath.Base(destination)).WithCause(scrub(errors.Join(copyErr, closeErr), s.Token))
	}
	if n > limit {
		return clierror.New("SW_UPDATE_DOWNLOAD_FAILED", filepath.Base(destination)+" is larger than allowed")
	}
	return nil
}
