package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"golang.org/x/crypto/ssh"
)

// stagedUpdater is an UpdateService that records the options it is given.
type stagedUpdater struct {
	fakeUpdater
	opts      updater.InstallOptions
	checkOpts updater.InstallOptions
	result    updater.Result
	finalized bool
}

func (s *stagedUpdater) InstallWithOptions(_ context.Context, opts updater.InstallOptions) (updater.Result, error) {
	s.opts = opts
	return s.result, nil
}

func (s *stagedUpdater) CheckWithOptions(_ context.Context, opts updater.InstallOptions) (updater.Status, error) {
	s.checkOpts = opts
	return updater.Status{Current: "v1.0.0", Available: "v1.1.0-beta.1", UpdateAvailable: true, Channel: opts.Channel}, nil
}

func (s *stagedUpdater) FinalizePrivileged(context.Context) (updater.Result, error) {
	s.finalized = true
	return updater.Result{Version: "v1.1.0", ActivePath: "/tmp/forge"}, nil
}

func runUpdate(t *testing.T, service UpdateService, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	command := NewRootCommand(Dependencies{Out: &out, ErrOut: &out, Updater: service})
	command.SetArgs(args)
	err := command.Execute()
	return out.String(), err
}

func TestUpdateFlagsReachTheUpdater(t *testing.T) {
	service := &stagedUpdater{result: updater.Result{Version: "v1.1.0", ActivePath: "/tmp/forge"}}
	if _, err := runUpdate(t, service, "update", "--channel", "beta", "--mirror-url", "https://mirror.example/forge", "--wait-for-drain", "--if-idle", "--apply-daemon"); err != nil {
		t.Fatal(err)
	}
	want := updater.InstallOptions{Channel: "beta", MirrorURL: "https://mirror.example/forge", WaitForDrain: true, IfIdle: true, ApplyDaemon: true}
	if !reflect.DeepEqual(service.opts, want) {
		t.Fatalf("options = %+v, want %+v", service.opts, want)
	}
	if _, err := runUpdate(t, service, "update", "--stage-only", "--version", "v1.1.0"); err != nil {
		t.Fatal(err)
	}
	if want := (updater.InstallOptions{Version: "v1.1.0", StageOnly: true}); !reflect.DeepEqual(service.opts, want) {
		t.Fatalf("options = %+v, want %+v", service.opts, want)
	}
	if _, err := runUpdate(t, service, "update", "--check", "--channel", "canary"); err != nil {
		t.Fatal(err)
	}
	if service.checkOpts.Channel != "canary" {
		t.Fatalf("check options = %+v", service.checkOpts)
	}
}

func TestUpdateRefusesContradictoryOrUnknownFlags(t *testing.T) {
	service := &stagedUpdater{}
	for name, args := range map[string][]string{
		"stage-only with if-idle":        {"update", "--stage-only", "--if-idle"},
		"stage-only with wait-for-drain": {"update", "--stage-only", "--wait-for-drain"},
		"check with stage-only":          {"update", "--check", "--stage-only"},
		"from with channel":              {"update", "--from", "dist", "--channel", "beta"},
		"unknown channel":                {"update", "--channel", "nightly"},
		"local is not a channel":         {"update", "--channel", "local"},
	} {
		if _, err := runUpdate(t, service, args...); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An updater that cannot honour the flags says so rather than ignoring them.
	if _, err := runUpdate(t, &fakeUpdater{}, "update", "--stage-only"); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_INTERNAL") {
		t.Fatalf("%v", err)
	}
}

func TestUpdateReportsStagedDeferredAndPendingPrivilegedReleases(t *testing.T) {
	for name, c := range map[string]struct {
		result updater.Result
		args   []string
		text   string
		json   string
	}{
		"staged": {
			updater.Result{Version: "v1.1.0", ActivePath: "/home/dev/.local/bin/forge", ReleaseDir: "/r/v1.1.0-abc", Staged: true},
			[]string{"update", "--stage-only"},
			"Staged Somewhere v1.1.0 at /r/v1.1.0-abc. Run sw update to apply it.\n",
			"\"staged\": true",
		},
		"deferred": {
			updater.Result{Version: "v1.1.0", ActivePath: "/p", ReleaseDir: "/r/v1.1.0-abc", Staged: true, Deferred: true, DeferReason: "a VPN sign-in is waiting for a code"},
			[]string{"update", "--if-idle"},
			"Staged Somewhere v1.1.0 at /r/v1.1.0-abc; the update is deferred: a VPN sign-in is waiting for a code. Run sw update to apply it.\n",
			"\"defer_reason\": \"a VPN sign-in is waiting for a code\"",
		},
		"privileged": {
			updater.Result{Version: "v1.1.0", ActivePath: "/p", PendingPrivileged: true, PrivilegedHint: updater.PrivilegedFinalizeHint},
			[]string{"update", "--apply-daemon"},
			"Installed Somewhere v1.1.0 at /p\nA root-owned helper changed. Install it with: sudo somewhere update finalize-privileged\n",
			"\"privileged_hint\": \"sudo somewhere update finalize-privileged\"",
		},
		"dev-override": {
			updater.Result{Version: "dev-1", ActivePath: "/p", DevOverride: &updater.DevOverride{Active: true, ReturnChannel: updater.ChannelBeta}},
			[]string{"update", "--from", "dist"},
			"Installed Somewhere dev-1 at /p\nDev override active (return channel: beta).\n",
			"\"return_channel\": \"beta\"",
		},
		"cleared-dev-override": {
			updater.Result{Version: "v1.2.0", ActivePath: "/p", ClearedDevOverride: true},
			[]string{"update", "--channel", "canary"},
			"Installed Somewhere v1.2.0 at /p\nCleared dev override.\n",
			"\"cleared_dev_override\": true",
		},
	} {
		text, err := runUpdate(t, &stagedUpdater{result: c.result}, append(append([]string{}, c.args...), "--output", "table")...)
		if err != nil || text != c.text {
			t.Errorf("%s: %q, %v", name, text, err)
		}
		out, err := runUpdate(t, &stagedUpdater{result: c.result}, append(append([]string{}, c.args...), "--output", "json")...)
		if err != nil || !strings.Contains(out, c.json) {
			t.Errorf("%s json: %q, %v", name, out, err)
		}
		quiet, err := runUpdate(t, &stagedUpdater{result: c.result}, append(append([]string{}, c.args...), "--output", "quiet")...)
		if err != nil || quiet != c.result.Version+"\n" {
			t.Errorf("%s quiet: %q, %v", name, quiet, err)
		}
	}
}

func TestUpdateFromResolvesReturnChannelFromConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := dir + "/config.yaml"
	if err := os.WriteFile(cfgPath, []byte("updates:\n  channel: beta\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	service := &stagedUpdater{result: updater.Result{Version: "dev-1", ActivePath: "/p"}}
	if _, err := runUpdate(t, service, "--config", cfgPath, "update", "--from", "dist"); err != nil {
		t.Fatalf("update --from with beta config: %v", err)
	}
	if service.opts.ReturnChannel != updater.ChannelBeta {
		t.Fatalf("expected ReturnChannel=beta, got %q", service.opts.ReturnChannel)
	}

	if err := os.WriteFile(cfgPath, []byte("updates:\n  channel: local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := runUpdate(t, service, "--config", cfgPath, "update", "--from", "dist"); err != nil {
		t.Fatalf("update --from with local config: %v", err)
	}
	if service.opts.ReturnChannel != updater.ChannelCanary {
		t.Fatalf("expected ReturnChannel=canary fallback for local, got %q", service.opts.ReturnChannel)
	}
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", updater.ChannelStable},
		{"local", updater.ChannelCanary},
		{"beta", updater.ChannelBeta},
		{"canary", updater.ChannelCanary},
		{"stable", updater.ChannelStable},
	} {
		if got := resolveDevReturnChannel(tc.in); got != tc.want {
			t.Fatalf("resolveDevReturnChannel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestUpdateFinalizePrivilegedRoutesToTheUpdater(t *testing.T) {
	service := &stagedUpdater{}
	out, err := runUpdate(t, service, "update", "finalize-privileged")
	if err != nil || !service.finalized || !strings.Contains(out, "Installed the privileged helpers of Somewhere v1.1.0") {
		t.Fatalf("%q %v finalized=%t", out, err, service.finalized)
	}
	if _, err := runUpdate(t, &fakeUpdater{}, "update", "finalize-privileged"); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_INTERNAL") {
		t.Fatalf("%v", err)
	}
}

func TestPromoteReleaseManifestCommandWritesThePromotedManifest(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	command := NewRootCommand(Dependencies{Out: &out, ErrOut: &out})
	command.SetArgs([]string{"internal", "promote-release-manifest", "--in", "/nonexistent/in.json", "--dir", t.TempDir(), "--version", "v1.0.0", "--channel", "stable", "--out", t.TempDir() + "/out.json"})
	if err := command.Execute(); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_MANIFEST_MISSING") {
		t.Fatalf("a missing source manifest: %v", err)
	}
	command = NewRootCommand(Dependencies{Out: &out, ErrOut: &out})
	command.SetArgs([]string{"internal", "promote-release-manifest", "--channel", "stable"})
	if err := command.Execute(); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_PROMOTE_INVALID") {
		t.Fatalf("missing flags: %v", err)
	}
}

func TestUpdateStagedPreservesSavedReturnChannelAcrossConfigChange(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	stageSrc := t.TempDir()
	platform := runtime.GOOS + "-" + runtime.GOARCH
	platDir := filepath.Join(stageSrc, platform)
	if err := os.MkdirAll(platDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(platDir, "somewhere")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho somewhere\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	fp := ssh.FingerprintSHA256(signer.PublicKey())

	manifestPath := filepath.Join(stageSrc, updater.ManifestFilename)
	manifest, _, err := updater.WriteReleaseManifest(updater.WriteManifestOptions{
		Dir:       stageSrc,
		Layout:    "dist",
		Version:   "dev-20261227T120000Z-abc1234",
		Channel:   updater.ChannelLocal,
		Commit:    "abc1234",
		BuildDate: "2026-12-27T12:00:00Z",
		Out:       manifestPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := updater.EncodeReleaseManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	sigPEM, err := updater.SignSSHSig(signer, canonical, updater.DevReleaseNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageSrc, updater.ManifestSignatureFilename), sigPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	mgr := &updater.Manager{
		HomeDir:        home,
		HostOS:         runtime.GOOS,
		HostArch:       runtime.GOARCH,
		CurrentVersion: "v1.0.0",
		DiskAvailable:  func(string) (uint64, error) { return 1 << 30, nil },
		VerifyBinary:   func(string, string) error { return nil },
		Runner:         cliDevSignedRunner{version: manifest.Version, osName: runtime.GOOS, arch: runtime.GOARCH},
		BinaryRevision: func(string) (string, error) { return "", nil },
	}

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.toml")
	writeCfg := func(channel string) {
		body := "[updates]\nchannel = \"" + channel + "\"\nallow_dev_signers = [\"" + fp + "\"]\n"
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Stage while configured channel is beta.
	writeCfg("beta")
	out, err := runUpdate(t, mgr, "--config", cfgPath, "update", "--from", stageSrc, "--stage-only", "--output", "json")
	if err != nil {
		t.Fatalf("stage-only failed: %v\nout=%s", err, out)
	}

	// Find staged release directory from output JSON or filesystem.
	releasesDir := filepath.Join(home, ".local", "share", "somewhere", "releases")
	entries, err := os.ReadDir(releasesDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 staged release dir, entries=%v err=%v", entries, err)
	}
	stagedDir := filepath.Join(releasesDir, entries[0].Name())

	// Change configured channel to stable BEFORE activating staged release.
	writeCfg("stable")
	if out, err := runUpdate(t, mgr, "--config", cfgPath, "update", "--staged", stagedDir); err != nil {
		t.Fatalf("staged activation failed: %v\nout=%s", err, out)
	}

	lease, ok, err := updater.ReadDevOverride(home)
	if err != nil || !ok || !lease.Active || lease.ReturnChannel != updater.ChannelBeta {
		t.Fatalf("expected persisted return_channel=beta across config change, got lease=%+v ok=%v err=%v", lease, ok, err)
	}
}

type cliDevSignedRunner struct {
	version string
	osName  string
	arch    string
}

func (r cliDevSignedRunner) Run(_ context.Context, _ runner.Command) (runner.Result, error) {
	return runner.Result{
		Stdout: []byte(`{"product":"somewhere","command":"somewhere","version":"` + r.version + `","commit":"abc1234","os":"` + r.osName + `","arch":"` + r.arch + `"}`),
	}, nil
}

func (cliDevSignedRunner) Replace(runner.Command) error { return nil }
