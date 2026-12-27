package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// bundleHome is a home whose swd is the fake, with bundles in both roots.
type bundleHome struct {
	t       *testing.T
	fake    *twelveVerbFakeDaemon
	options *globalOptions
	daemon  daemonPaths
	config  string
	state   string
	// running is what the modules View shows, by Context.
	running map[string][]map[string]any
}

func newBundleHome(t *testing.T) *bundleHome {
	t.Helper()
	h := &bundleHome{t: t, fake: startTwelveVerbFakeDaemon(t), config: t.TempDir(), state: t.TempDir(), running: map[string][]map[string]any{}}
	t.Setenv("SW_STATE_DIR", h.state)
	t.Setenv("HOME", t.TempDir())
	h.options = &globalOptions{configPath: filepath.Join(h.config, "config.toml")}
	h.daemon = daemonPaths{socket: h.fake.socket}
	h.fake.viewPage = func(name string, r *http.Request) map[string]any {
		if name != "modules" {
			return nil
		}
		return map[string]any{"view": name, "cursor": h.fake.authority + ":1:3", "coverage": []any{}, "omissions": map[string]any{"rows": 0}, "rows": h.running[r.URL.Query().Get("context")]}
	}
	return h
}

func (h *bundleHome) write(path, text string) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// install puts version of the provider bundle sw-kind-demo in the store and returns its Generation.
func (h *bundleHome) install(version string, out io.Writer) string {
	h.t.Helper()
	built := filepath.Join(h.t.TempDir(), "bundle")
	manifest := `{"bundle":"sw-kind-demo","version":"` + version + `","provider":{"kind":"demo"}}`
	h.write(filepath.Join(built, "manifest.json"), manifest)
	h.write(filepath.Join(built, "schemas.json"), `{}`)
	executable := filepath.Join(built, "sw-kind-demo")
	h.write(executable, fakeBundleHelloScript(h.t, []byte(manifest), version))
	if err := os.Chmod(executable, 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := installBuiltProviderBundleWithDaemon(h.t.Context(), out, h.options, h.daemon, built, executable, built, "", false); err != nil {
		h.t.Fatal(err)
	}
	bundle, ok := readInstalledBundle(filepath.Join(h.state, "bundles", "sw-kind-demo"))
	if !ok {
		h.t.Fatal("nothing was installed")
	}
	return bundle.generation
}

// leaveCopy leaves version as a flat copy in the older bundle root.
func (h *bundleHome) leaveCopy(bundle, version string) string {
	h.t.Helper()
	dir := filepath.Join(h.config, "bundles", bundle)
	h.write(filepath.Join(dir, "manifest.json"), `{"bundle":"`+bundle+`","version":"`+version+`","provider":{"kind":"demo"}}`)
	h.write(filepath.Join(dir, "install.json"), `{"executable":"x","executable_sha256":"`+strings.Repeat("a", 64)+`"}`)
	return dir
}

func (h *bundleHome) runs(contextName, digest string) {
	h.running[contextName] = []map[string]any{{"bundle": "sw-kind-demo", "state": "ready", "digest": digest}}
}

func (h *bundleHome) pin(byContext map[string]string) {
	h.t.Helper()
	raw, err := json.Marshal(bundlePins{"sw-kind-demo": byContext})
	if err != nil {
		h.t.Fatal(err)
	}
	h.write(filepath.Join(h.state, "extensions-context-generations.json"), string(raw))
}

func (h *bundleHome) notices() []bundleNotice {
	h.t.Helper()
	notices, err := bundleNotices(h.t.Context(), h.options, h.daemon, h.daemon.clientForCmd(nil), true)
	if err != nil {
		h.t.Fatal(err)
	}
	return notices
}

func TestInstallSaysWhichGenerationRunsNowAndHowToSwitch(t *testing.T) {
	h := newBundleHome(t)
	restart := swdRestartCommand(runtime.GOOS, os.Getuid())

	var out strings.Builder
	first := h.install("1", &out)
	if got := out.String(); !strings.Contains(got, "installed: "+first+"\n  running:   none\n") || !strings.Contains(got, restart) {
		t.Fatalf("with nothing running:\n%s", got)
	}

	h.runs("default", first)
	out.Reset()
	second := h.install("2", &out)
	if got := out.String(); !strings.Contains(got, "installed: "+second+"\n  running:   "+first+"\n") || !strings.Contains(got, "To switch: "+restart) {
		t.Fatalf("with the old one running:\n%s", got)
	}

	h.runs("default", second)
	out.Reset()
	h.install("2", &out)
	if got := out.String(); !strings.Contains(got, "running:   "+second+" (the installed one)\n") || strings.Contains(got, "restart") {
		t.Fatalf("with the installed one running:\n%s", got)
	}

	h.daemon.socket = filepath.Join(h.t.TempDir(), "none.sock")
	out.Reset()
	h.install("2", &out)
	if got := out.String(); !strings.Contains(got, "running:   unknown, since swd could not be reached: ") {
		t.Fatalf("with no swd:\n%s", got)
	}
}

func TestANoticeNamesARunningGenerationThatIsNotTheInstalledOne(t *testing.T) {
	h := newBundleHome(t)
	first := h.install("1", io.Discard)
	h.runs("default", first)
	if got := h.notices(); len(got) != 0 {
		t.Fatalf("the installed one runs: %+v", got)
	}

	h.pin(map[string]string{"@current": first, "default": first})
	second := h.install("2", io.Discard)
	got := h.notices()
	if len(got) != 1 || !strings.Contains(got[0].Message, "sw-kind-demo "+shortDigest(first)+" (installed: "+shortDigest(second)+")") || got[0].Fix != swdRestartCommand(runtime.GOOS, os.Getuid()) {
		t.Fatalf("the old one runs: %+v", got)
	}

	// The provider table stays whole on stdout, and the warning goes beside it.
	h.fake.views["providers"] = []map[string]any{}
	stdout, stderr, err := h.fake.run(nil, "provider", "list", "-o", "json", "--config", h.options.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid([]byte(stdout)) || !strings.Contains(stderr, "warning: swd still runs sw-kind-demo") {
		t.Fatalf("stdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
	stdout, _, err = h.fake.run(nil, "doctor", "--config", h.options.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "bundle/running") || !strings.Contains(stdout, "swd still runs sw-kind-demo") {
		t.Fatalf("doctor:\n%s", stdout)
	}
}

func TestANoticeSaysWhenARestartWouldKeepTheOldGeneration(t *testing.T) {
	h := newBundleHome(t)
	first := h.install("1", io.Discard)
	second := h.install("2", io.Discard)
	h.pin(map[string]string{"@current": second, "default": second, "work": first})
	h.runs("default", second)
	h.runs("work", first)
	got := h.notices()
	if len(got) != 1 || !strings.Contains(got[0].Message, "in context work") || !strings.Contains(got[0].Message, "a restart keeps it") || !strings.HasPrefix(got[0].Fix, `sw mcp call kernel.module.stop.v1 '{"bundle":"sw-kind-demo"}' --context work && `) {
		t.Fatalf("a held Context: %+v", got)
	}
}

func TestAHeldBundlesReleaseQuotesItsName(t *testing.T) {
	name := `it's "odd"`
	out, err := exec.Command("sh", "-c", `sw() { printf '%s' "$4"; exit; }; `+holdRelease(runningBundle{Bundle: name, Context: "default"})).Output() // #nosec G204 -- the command under test.
	var arguments struct {
		Bundle string `json:"bundle"`
	}
	if err != nil || json.Unmarshal(out, &arguments) != nil || arguments.Bundle != name {
		t.Fatalf("the shell passes %q, err=%v", out, err)
	}
}

func TestANoticeNamesACopyTheStoreHides(t *testing.T) {
	h := newBundleHome(t)
	installed := h.install("2", io.Discard)
	h.runs("default", installed)
	dir := h.leaveCopy("sw-kind-demo", "1")
	h.leaveCopy("sw-kind-only-here", "1")
	got := h.notices()
	if len(got) != 1 || got[0].Name != "hidden" || got[0].Fix != "rm -rf "+dir {
		t.Fatalf("a hidden copy: %+v", got)
	}

	// swd still needs a copy a Context is pinned to.
	copied, ok := readInstalledBundle(dir)
	if !ok {
		t.Fatal("the copy does not read")
	}
	h.pin(map[string]string{"@current": installed, "default": installed, "work": copied.generation})
	if got := h.notices(); len(got) != 0 {
		t.Fatalf("a pinned copy: %+v", got)
	}
}

func TestRestartCommandIsTheServiceManagersOwn(t *testing.T) {
	for goos, want := range map[string]string{
		"linux":  "systemctl --user restart swd.service",
		"darwin": "launchctl kickstart -k gui/501/dev.fairlycertain.somewhere.swd",
	} {
		if got := swdRestartCommand(goos, 501); got != want {
			t.Errorf("%s: %q, want %q", goos, got, want)
		}
	}
}

func TestProviderAddFindsABundleInTheStore(t *testing.T) {
	h := newBundleHome(t)
	h.install("1", io.Discard)
	if err := providerAdd(t.Context(), io.Discard, io.Discard, h.options, "", "demo", "demo-eu", "", false); err != nil {
		t.Fatal(err)
	}
	err := providerAdd(t.Context(), io.Discard, io.Discard, h.options, "", "absent", "", "", false)
	if reasonOf(err) != "SW_PROVIDER_KIND_UNKNOWN" {
		t.Fatalf("a kind nobody installed: %v", err)
	}
}
