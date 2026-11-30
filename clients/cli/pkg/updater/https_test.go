package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeGitHub serves the slice of the GitHub Releases API that HTTPSReleaseSource reads.
type fakeGitHub struct {
	server   *httptest.Server
	mu       sync.Mutex
	auths    []string
	releases []githubRelease
	files    map[string][]byte
}

func newFakeGitHub(t *testing.T, tags map[string]bool) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{files: map[string][]byte{}}
	for tag, draft := range tags {
		release := githubRelease{TagName: tag, Draft: draft}
		for _, name := range []string{ManifestFilename, ManifestSignatureFilename, "forge_linux_amd64.tar.gz"} {
			id := tag + "/" + name
			release.Assets = append(release.Assets, githubAsset{Name: name, URL: "ASSET/" + id})
			f.files[id] = []byte("content of " + id)
		}
		f.releases = append(f.releases, release)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.auths = append(f.auths, r.Header.Get("Authorization"))
		f.mu.Unlock()
		path := r.URL.Path
		switch {
		case path == "/repos/o/r/releases":
			f.write(w, f.releases)
		case strings.HasPrefix(path, "/repos/o/r/releases/tags/"):
			tag := strings.TrimPrefix(path, "/repos/o/r/releases/tags/")
			for _, release := range f.releases {
				if release.TagName == tag {
					f.write(w, release)
					return
				}
			}
			http.NotFound(w, r)
		case strings.HasPrefix(path, "/asset/"):
			data, ok := f.files[strings.TrimPrefix(path, "/asset/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(data)
		default:
			http.NotFound(w, r)
		}
	})
	f.server = httptest.NewTLSServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeGitHub) write(w http.ResponseWriter, value any) {
	// Asset URLs are rewritten to this server on the way out.
	data, _ := json.Marshal(value)
	_, _ = w.Write([]byte(strings.ReplaceAll(string(data), "ASSET/", f.server.URL+"/asset/")))
}

func (f *fakeGitHub) source(channel, token string) *HTTPSReleaseSource {
	return &HTTPSReleaseSource{Repository: "o/r", Channel: channel, Token: token, APIBase: f.server.URL, Client: f.server.Client()}
}

func TestHTTPSReleaseSourceResolvesTheHighestVersionTheChannelFollows(t *testing.T) {
	t.Parallel()
	f := newFakeGitHub(t, map[string]bool{
		"v1.2.0":                   false,
		"v1.3.0-beta.2":            false,
		"v1.3.0-beta.10":           false,
		"v1.4.0-canary.9.abcdef1":  false,
		"v1.4.0-canary.12.abcdef2": false,
		"v9.9.9":                   true,
		"not-a-version":            false,
	})
	for channel, want := range map[string]string{
		"":       "v1.2.0",
		"stable": "v1.2.0",
		"beta":   "v1.3.0-beta.10",
		"canary": "v1.4.0-canary.12.abcdef2",
	} {
		release, err := f.source(channel, "").Resolve(context.Background(), "")
		if err != nil || release.Version != want {
			t.Errorf("channel %q = %v, %v; want %s", channel, release, err, want)
		}
	}
	release, err := f.source("stable", "").Resolve(context.Background(), "v1.3.0-beta.2")
	if err != nil || release.Version != "v1.3.0-beta.2" {
		t.Fatalf("an exact pre-release must resolve: %v %v", release, err)
	}
	for _, requested := range []string{"v9.9.9", "v1.2.0.1", "v7.7.7"} {
		if _, err := f.source("stable", "").Resolve(context.Background(), requested); err == nil {
			t.Errorf("%s resolved, a draft, a malformed or a missing release must not", requested)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, auth := range f.auths {
		if auth != "" {
			t.Fatalf("a public repository was read with credentials: %q", auth)
		}
	}
}

func TestHTTPSReleaseSourceSendsTheTokenToTheAPIAndNeverPrintsIt(t *testing.T) {
	t.Parallel()
	f := newFakeGitHub(t, map[string]bool{"v1.0.0": false})
	const token = "ghp_secret_token_value"
	if _, err := f.source("stable", token).Resolve(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	got := f.auths[0]
	f.mu.Unlock()
	if got != "Bearer "+token {
		t.Fatalf("Authorization = %q", got)
	}
	// An unreachable server and a refusal both name the problem without the token.
	dead := &HTTPSReleaseSource{Repository: "o/r", Token: token, APIBase: "https://127.0.0.1:1", Client: f.server.Client()}
	_, err := dead.Resolve(context.Background(), "")
	if err == nil || strings.Contains(fmt.Sprintf("%v %+v", err, err), token) {
		t.Fatalf("unreachable server error leaks or is nil: %v", err)
	}
	refusing := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	t.Cleanup(refusing.Close)
	limited := &HTTPSReleaseSource{Repository: "o/r", Token: token, APIBase: refusing.URL, Client: refusing.Client()}
	_, err = limited.Resolve(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "SW_GITHUB_AUTH_REQUIRED") || strings.Contains(err.Error(), token) {
		t.Fatalf("rate-limit refusal: %v", err)
	}
}

func TestHTTPSReleaseSourceDownloadsManifestAndComponentsFromGitHub(t *testing.T) {
	t.Parallel()
	f := newFakeGitHub(t, map[string]bool{"v1.0.0": false})
	source := f.source("stable", "")
	release := Release{Version: "v1.0.0"}
	dir := t.TempDir()
	if err := source.DownloadManifest(context.Background(), release, dir); err != nil {
		t.Fatal(err)
	}
	manifest := ReleaseManifest{Platforms: map[string]PlatformRelease{
		"linux-amd64": {Components: map[string]ComponentRelease{"forge": {Archive: "forge_linux_amd64.tar.gz"}}},
	}}
	if err := source.DownloadComponents(context.Background(), release, manifest, dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{ManifestFilename, ManifestSignatureFilename, "forge_linux_amd64.tar.gz"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(data) != "content of v1.0.0/"+name {
			t.Errorf("%s = %q, %v", name, data, err)
		}
	}
	manifest.Platforms["linux-amd64"].Components["forge"] = ComponentRelease{Archive: "../escape.tar.gz"}
	if err := source.DownloadComponents(context.Background(), release, manifest, dir); err == nil {
		t.Fatal("a manifest naming a path outside the download directory was fetched")
	}
}

// fakeMirror serves channels/<channel>.json and the release files of a generic mirror.
func fakeMirror(t *testing.T, channelJSON string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var server *httptest.Server
	mux.HandleFunc("/channels/beta.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.ReplaceAll(channelJSON, "MIRROR", server.URL)))
	})
	mux.HandleFunc("/files/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("mirror " + strings.TrimPrefix(r.URL.Path, "/files/")))
	})
	mux.HandleFunc("/releases/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fallback " + strings.TrimPrefix(r.URL.Path, "/releases/")))
	})
	server = httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	return server
}

func TestHTTPSReleaseSourceUsesAGenericMirror(t *testing.T) {
	t.Parallel()
	server := fakeMirror(t, `{"channel":"beta","version":"v1.3.0-beta.4","manifest_url":"MIRROR/files/release-manifest.json","signature_url":"MIRROR/files/release-manifest.sig","assets_base_url":"MIRROR/files"}`)
	source := &HTTPSReleaseSource{Channel: "beta", MirrorURL: server.URL, Client: server.Client()}
	release, err := source.Resolve(context.Background(), "")
	if err != nil || release.Version != "v1.3.0-beta.4" {
		t.Fatalf("%v %v", release, err)
	}
	dir := t.TempDir()
	if err := source.DownloadManifest(context.Background(), release, dir); err != nil {
		t.Fatal(err)
	}
	manifest := ReleaseManifest{Platforms: map[string]PlatformRelease{
		"linux-amd64": {Components: map[string]ComponentRelease{"forge": {Archive: "forge_linux_amd64.tar.gz"}}},
	}}
	if err := source.DownloadComponents(context.Background(), release, manifest, dir); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		ManifestFilename:           "mirror release-manifest.json",
		ManifestSignatureFilename:  "mirror release-manifest.sig",
		"forge_linux_amd64.tar.gz": "mirror forge_linux_amd64.tar.gz",
	} {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(data) != want {
			t.Errorf("%s = %q, %v", name, data, err)
		}
	}
	// An exact version the channel file does not name falls back to releases/<version>/.
	exact, err := source.Resolve(context.Background(), "v1.2.0")
	if err != nil || !strings.HasSuffix(exact.ManifestURL, "/releases/v1.2.0/release-manifest.json") {
		t.Fatalf("%v %v", exact, err)
	}
}

func TestHTTPSReleaseSourceRefusesAnUnsafeMirror(t *testing.T) {
	t.Parallel()
	for name, source := range map[string]*HTTPSReleaseSource{
		"plain http":     {MirrorURL: "http://mirror.example/forge"},
		"credentials":    {MirrorURL: "https://user:pw@mirror.example/forge"},
		"not a url":      {MirrorURL: "mirror.example"},
		"unknown":        {Channel: "nightly"},
		"local requests": {Channel: "stable", MirrorURL: "file:///tmp/mirror"},
	} {
		if _, err := source.Resolve(context.Background(), ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A channel file that names a version the channel does not follow is not trusted.
	server := fakeMirror(t, `{"channel":"beta","version":"v1.3.0-canary.1.abcdef1","manifest_url":"MIRROR/files/m","signature_url":"MIRROR/files/s","assets_base_url":"MIRROR/files"}`)
	source := &HTTPSReleaseSource{Channel: "beta", MirrorURL: server.URL, Client: server.Client()}
	if _, err := source.Resolve(context.Background(), ""); err == nil {
		t.Fatal("a beta channel accepted a canary release")
	}
}

func TestTokenFromEnvPrefersForgeThenGitHubThenGH(t *testing.T) {
	t.Parallel()
	env := map[string]string{"GH_TOKEN": "gh", "GITHUB_TOKEN": " github ", "SOMEWHERE_GITHUB_TOKEN": ""}
	get := func(k string) string { return env[k] }
	if got := TokenFromEnv(get); got != "github" {
		t.Fatalf("got %q", got)
	}
	env["SOMEWHERE_GITHUB_TOKEN"] = "forge"
	if got := TokenFromEnv(get); got != "forge" {
		t.Fatalf("got %q", got)
	}
	if got := TokenFromEnv(func(string) string { return "" }); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestCleanHostCanaryUpdateAndRollbackWithoutGH(t *testing.T) {
	// Ensure no `gh` binary exists on PATH so update resolution and downloads rely solely on HTTPS.
	t.Setenv("PATH", t.TempDir())

	home := t.TempDir()
	mgr, signer := fixtureManagerWithSigner(home, "v1.4.0-canary.11.abcdef1")
	signersPath := filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(signersPath, []byte(signer.allowedSigner+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	serveVersion := func(ver string) *httptest.Server {
		staging := t.TempDir()
		src := fixtureManifestSource{version: ver, signer: signer, includeAll: true}
		if err := src.Download(context.Background(), Release{Version: ver}, staging); err != nil {
			t.Fatal(err)
		}
		var srv *httptest.Server
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/channels/canary.json":
				_, _ = fmt.Fprintf(w,
					`{"channel":"canary","version":%q,"manifest_url":"%s/files/%s","signature_url":"%s/files/%s","assets_base_url":"%s/files"}`,
					ver, srv.URL, ManifestFilename, srv.URL, ManifestSignatureFilename, srv.URL)
			default:
				name := strings.TrimPrefix(r.URL.Path, "/files/")
				if strings.Contains(name, "/") || name == "" {
					http.NotFound(w, r)
					return
				}
				data, err := os.ReadFile(filepath.Join(staging, name))
				if err != nil {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write(data)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	v1Server := serveVersion("v1.4.0-canary.11.abcdef1")
	mgr.CurrentVersion = "v1.4.0-canary.10.abcdef0"
	mgr.HostOS = "linux"
	mgr.HostArch = "amd64"
	mgr.Source = &HTTPSReleaseSource{
		Channel:   ChannelCanary,
		MirrorURL: v1Server.URL,
		Client:    v1Server.Client(),
	}
	res1, err := mgr.InstallWithOptions(context.Background(), InstallOptions{
		Channel:     ChannelCanary,
		SignersPath: signersPath,
	})
	if err != nil {
		t.Fatalf("initial canary install without gh: %v", err)
	}

	v2Server := serveVersion("v1.4.0-canary.12.abcdef2")
	mgr.CurrentVersion = res1.Version
	mgr.Source = &HTTPSReleaseSource{
		Channel:   ChannelCanary,
		MirrorURL: v2Server.URL,
		Client:    v2Server.Client(),
	}
	res2, err := mgr.InstallWithOptions(context.Background(), InstallOptions{
		Channel:     ChannelCanary,
		SignersPath: signersPath,
	})
	if err != nil {
		t.Fatalf("upgrade canary install without gh: %v", err)
	}
	if res2.Version != "v1.4.0-canary.12.abcdef2" {
		t.Fatalf("upgraded version = %q", res2.Version)
	}

	rolled, err := mgr.Rollback()
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rolled.Version != "v1.4.0-canary.11.abcdef1" || rolled.ReleaseDir != res1.ReleaseDir {
		t.Fatalf("Rollback result = %+v, want v1.4.0-canary.11.abcdef1 (%s)", rolled, res1.ReleaseDir)
	}
}
