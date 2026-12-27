package updater

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type scriptRunner struct {
	calls []string
	fn    func(runner.Command) (runner.Result, error)
}

func (r *scriptRunner) Run(_ context.Context, cmd runner.Command) (runner.Result, error) {
	r.calls = append(r.calls, cmd.Name+" "+strings.Join(cmd.Args, " "))
	if r.fn != nil {
		return r.fn(cmd)
	}
	return runner.Result{}, nil
}

func (r *scriptRunner) Replace(runner.Command) error { return nil }

func TestLinuxSiblingRestartBehavior(t *testing.T) {
	t.Parallel()

	t.Run("active unit restarts", func(t *testing.T) {
		t.Parallel()
		sr := &scriptRunner{fn: func(cmd runner.Command) (runner.Result, error) {
			return runner.Result{ExitCode: 0}, nil
		}}
		mgr := &Manager{HomeDir: t.TempDir(), HostOS: "linux", HostArch: "amd64", Runner: sr}
		results, err := mgr.defaultRestartSiblings(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(results) != 1 || results[0].Unit != artifactCacheSystemdUnit || results[0].Action != "restarted" {
			t.Fatalf("unexpected results: %+v", results)
		}
		if len(sr.calls) != 2 || sr.calls[0] != "systemctl --user is-active sw-artifact-cache.service" || sr.calls[1] != "systemctl --user restart sw-artifact-cache.service" {
			t.Fatalf("unexpected calls: %v", sr.calls)
		}
	})

	t.Run("inactive or absent unit skips quietly", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			res  runner.Result
		}{
			{"inactive stdout", runner.Result{ExitCode: 3, Stdout: []byte("inactive\n")}},
			{"failed stdout", runner.Result{ExitCode: 3, Stdout: []byte("failed\n")}},
			{"deactivating stdout", runner.Result{ExitCode: 3, Stdout: []byte("deactivating\n")}},
			{"unknown stdout", runner.Result{ExitCode: 4, Stdout: []byte("unknown\n")}},
			{"unit could not be found", runner.Result{ExitCode: 4, Stderr: []byte("Unit sw-artifact-cache.service could not be found.\n")}},
		} {
			sr := &scriptRunner{fn: func(cmd runner.Command) (runner.Result, error) {
				return tc.res, errors.New("exit status non-zero")
			}}
			mgr := &Manager{HomeDir: t.TempDir(), HostOS: "linux", HostArch: "amd64", Runner: sr}
			results, err := mgr.defaultRestartSiblings(context.Background())
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if len(results) != 1 || results[0].Action != "skipped" {
				t.Fatalf("%s: unexpected results: %+v", tc.name, results)
			}
			if len(sr.calls) != 1 {
				t.Fatalf("%s: must not restart inactive unit; calls=%v", tc.name, sr.calls)
			}
		}
	})

	t.Run("supervisor failure propagates error", func(t *testing.T) {
		t.Parallel()
		sr := &scriptRunner{fn: func(cmd runner.Command) (runner.Result, error) {
			return runner.Result{ExitCode: 1, Stderr: []byte("Failed to connect to bus: No medium found\n")}, errors.New("exit status 1")
		}}
		mgr := &Manager{HomeDir: t.TempDir(), HostOS: "linux", HostArch: "amd64", Runner: sr}
		results, err := mgr.defaultRestartSiblings(context.Background())
		if err == nil || !strings.Contains(err.Error(), "Failed to connect to bus") {
			t.Fatalf("expected supervisor error to propagate, got %v", err)
		}
		if len(results) != 1 || results[0].Action != "failed" {
			t.Fatalf("unexpected results: %+v", results)
		}
	})

	t.Run("cancelled context returns context error immediately", func(t *testing.T) {
		t.Parallel()
		sr := &scriptRunner{}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		mgr := &Manager{HomeDir: t.TempDir(), HostOS: "linux", HostArch: "amd64", Runner: sr}
		_, err := mgr.defaultRestartSiblings(ctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if len(sr.calls) != 0 {
			t.Fatalf("must not invoke systemctl after cancellation; calls=%v", sr.calls)
		}
	})

	t.Run("active unit restart failure fails loudly with stderr", func(t *testing.T) {
		t.Parallel()
		sr := &scriptRunner{fn: func(cmd runner.Command) (runner.Result, error) {
			if len(cmd.Args) >= 2 && cmd.Args[1] == "is-active" {
				return runner.Result{ExitCode: 0}, nil
			}
			return runner.Result{ExitCode: 1, Stderr: []byte("unit masked by admin")}, errors.New("exit status 1")
		}}
		mgr := &Manager{HomeDir: t.TempDir(), HostOS: "linux", HostArch: "amd64", Runner: sr}
		results, err := mgr.defaultRestartSiblings(context.Background())
		if err == nil || !strings.Contains(err.Error(), "unit masked by admin") {
			t.Fatalf("expected stderr in error, got %v", err)
		}
		if len(results) != 1 || results[0].Action != "failed" || !strings.Contains(results[0].Err, "unit masked by admin") {
			t.Fatalf("unexpected results: %+v", results)
		}
	})
}

func TestDarwinSiblingRestartBehavior(t *testing.T) {
	t.Parallel()

	t.Run("missing plist skips quietly", func(t *testing.T) {
		t.Parallel()
		sr := &scriptRunner{}
		mgr := &Manager{HomeDir: t.TempDir(), HostOS: "darwin", HostArch: "arm64", Runner: sr}
		results, err := mgr.defaultRestartSiblings(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(results) != 1 || results[0].Action != "skipped" {
			t.Fatalf("unexpected results: %+v", results)
		}
		if len(sr.calls) != 0 {
			t.Fatalf("unexpected launchctl calls: %v", sr.calls)
		}
	})

	t.Run("plist exists but not loaded skips quietly", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		plist := filepath.Join(home, "Library", "LaunchAgents", artifactCacheLaunchdLabel+".plist")
		if err := os.MkdirAll(filepath.Dir(plist), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plist, []byte("<plist/>"), 0o644); err != nil {
			t.Fatal(err)
		}
		sr := &scriptRunner{fn: func(cmd runner.Command) (runner.Result, error) {
			return runner.Result{ExitCode: 113}, errors.New("Could not find service")
		}}
		mgr := &Manager{HomeDir: home, HostOS: "darwin", HostArch: "arm64", Runner: sr}
		results, err := mgr.defaultRestartSiblings(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(results) != 1 || results[0].Action != "skipped" || len(sr.calls) != 1 {
			t.Fatalf("unexpected results=%+v calls=%v", results, sr.calls)
		}
	})

	t.Run("loaded-but-stopped plist skips quietly without kickstart", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		plist := filepath.Join(home, "Library", "LaunchAgents", artifactCacheLaunchdLabel+".plist")
		if err := os.MkdirAll(filepath.Dir(plist), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plist, []byte("<plist/>"), 0o644); err != nil {
			t.Fatal(err)
		}
		sr := &scriptRunner{fn: func(cmd runner.Command) (runner.Result, error) {
			return runner.Result{ExitCode: 0, Stdout: []byte("gui/501/dev.fairlycertain.somewhere.artifact-cache = {\n\tstate = not running\n}\n")}, nil
		}}
		mgr := &Manager{HomeDir: home, HostOS: "darwin", HostArch: "arm64", Runner: sr}
		results, err := mgr.defaultRestartSiblings(context.Background())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(results) != 1 || results[0].Action != "skipped" || len(sr.calls) != 1 {
			t.Fatalf("expected stopped agent skipped without kickstart: results=%+v calls=%v", results, sr.calls)
		}
	})

	t.Run("unexpected launchctl print error propagates", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		plist := filepath.Join(home, "Library", "LaunchAgents", artifactCacheLaunchdLabel+".plist")
		if err := os.MkdirAll(filepath.Dir(plist), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plist, []byte("<plist/>"), 0o644); err != nil {
			t.Fatal(err)
		}
		sr := &scriptRunner{fn: func(cmd runner.Command) (runner.Result, error) {
			return runner.Result{ExitCode: 1, Stderr: []byte("Operation not permitted")}, errors.New("exit status 1")
		}}
		mgr := &Manager{HomeDir: home, HostOS: "darwin", HostArch: "arm64", Runner: sr}
		results, err := mgr.defaultRestartSiblings(context.Background())
		if err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
			t.Fatalf("expected launchctl error propagation, got %v", err)
		}
		if len(results) != 1 || results[0].Action != "failed" {
			t.Fatalf("unexpected results: %+v", results)
		}
	})

	t.Run("cancelled context returns context error immediately on macOS", func(t *testing.T) {
		t.Parallel()
		sr := &scriptRunner{}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		mgr := &Manager{HomeDir: t.TempDir(), HostOS: "darwin", HostArch: "arm64", Runner: sr}
		_, err := mgr.defaultRestartSiblings(ctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if len(sr.calls) != 0 {
			t.Fatalf("must not invoke launchctl after cancellation; calls=%v", sr.calls)
		}
	})

	t.Run("loaded running plist kickstarts and surfaces stderr on failure", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		plist := filepath.Join(home, "Library", "LaunchAgents", artifactCacheLaunchdLabel+".plist")
		if err := os.MkdirAll(filepath.Dir(plist), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plist, []byte("<plist/>"), 0o644); err != nil {
			t.Fatal(err)
		}
		srOK := &scriptRunner{fn: func(cmd runner.Command) (runner.Result, error) {
			if len(cmd.Args) > 0 && cmd.Args[0] == "print" {
				return runner.Result{ExitCode: 0, Stdout: []byte("gui/501/dev.fairlycertain.somewhere.artifact-cache = {\n\tstate = running\n}\n")}, nil
			}
			return runner.Result{ExitCode: 0}, nil
		}}
		mgr := &Manager{HomeDir: home, HostOS: "darwin", HostArch: "arm64", Runner: srOK}
		results, err := mgr.defaultRestartSiblings(context.Background())
		if err != nil || len(results) != 1 || results[0].Action != "restarted" || len(srOK.calls) != 2 {
			t.Fatalf("expected restart success: results=%+v err=%v calls=%v", results, err, srOK.calls)
		}
		if !strings.HasPrefix(srOK.calls[1], "launchctl kickstart -k gui/") {
			t.Fatalf("expected kickstart -k, got %q", srOK.calls[1])
		}

		srFail := &scriptRunner{fn: func(cmd runner.Command) (runner.Result, error) {
			if len(cmd.Args) > 0 && cmd.Args[0] == "print" {
				return runner.Result{ExitCode: 0, Stdout: []byte("\tstate = running\n")}, nil
			}
			return runner.Result{ExitCode: 1, Stderr: []byte("launchd refused kickstart")}, errors.New("exit status 1")
		}}
		mgr.Runner = srFail
		results, err = mgr.defaultRestartSiblings(context.Background())
		if err == nil || !strings.Contains(err.Error(), "launchd refused kickstart") {
			t.Fatalf("expected stderr error, got %v", err)
		}
		if len(results) != 1 || results[0].Action != "failed" {
			t.Fatalf("unexpected results: %+v", results)
		}
	})
}

func TestTransactionRestartsSiblingsAfterHealthGateAndRecordsFailure(t *testing.T) {
	t.Parallel()

	t.Run("runs after health gate and records restarted siblings", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		signer := newTestSigner(t, "release@example.com")
		roots, src := fullManifestSource(t, "v1.2.0", signer)
		mgr := fixtureManager(home, "v1.1.0")
		mgr.HostOS = "linux"
		mgr.HostArch = "amd64"
		mgr.Source = src
		mgr.TrustRoots = roots
		mgr.Clock = &steppingClock{now: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC), step: time.Second}
		mgr.DiskAvailable = func(string) (uint64, error) { return 1 << 30, nil }
		mgr.Runner = &argRunner{}

		var events []string
		probes := 0
		mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) {
			probes++
			events = append(events, "probe")
			if probes <= 2 {
				return &DaemonRunning{Daemon: "d1", Epoch: 1, Serving: 1, API: kernel.APIRange{Min: 8, Max: 8}}, nil
			}
			return &DaemonRunning{Daemon: "d1", Epoch: 2, Serving: 2, API: kernel.APIRange{Min: 8, Max: 8}}, nil
		}
		mgr.GiveWayDaemon = func(context.Context, string, string) error {
			events = append(events, "give_way")
			return nil
		}
		mgr.RestartSiblings = func(context.Context) ([]SiblingRestartResult, error) {
			events = append(events, "restart_siblings")
			return []SiblingRestartResult{
				{Unit: artifactCacheSystemdUnit, Action: "restarted"},
				{Unit: "other.service", Action: "skipped"},
			}, nil
		}

		res, err := mgr.InstallWithOptions(context.Background(), InstallOptions{ApplyDaemon: true})
		if err != nil {
			t.Fatalf("install failed: %v", err)
		}
		if len(res.RestartedSiblings) != 1 || res.RestartedSiblings[0] != artifactCacheSystemdUnit {
			t.Fatalf("unexpected RestartedSiblings: %+v", res.RestartedSiblings)
		}
		if len(events) == 0 || events[len(events)-1] != "restart_siblings" {
			t.Fatalf("expected restart_siblings after health probe, got %v", events)
		}
	})

	t.Run("failure reconciles receipts and dev-override, records update-state error, and returns SW_UPDATE_SIBLING_RESTART_FAILED", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		signer := newTestSigner(t, "release@example.com")
		roots, src := fullManifestSource(t, "v1.2.0", signer)
		mgr := fixtureManager(home, "v1.1.0")
		mgr.HostOS = "linux"
		mgr.HostArch = "amd64"
		mgr.Source = src
		mgr.TrustRoots = roots
		mgr.Clock = &steppingClock{now: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC), step: time.Second}
		mgr.DiskAvailable = func(string) (uint64, error) { return 1 << 30, nil }
		mgr.Runner = &argRunner{}

		// Pre-populate stale dev-override.json and stale receipt from a previous local build.
		if err := os.MkdirAll(mgr.installRoot(), 0o755); err != nil {
			t.Fatal(err)
		}
		staleLease, _ := json.Marshal(DevOverride{
			SchemaVersion: 1, Active: true, Version: "dev-20261226T000000Z-aaaaaaa",
			Commit: "aaaaaaa", InstalledAt: "2026-12-26T00:00:00Z", ReturnChannel: ChannelStable,
		})
		if err := os.WriteFile(mgr.devOverridePath(), staleLease, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := WriteComponentReceipt(home, ComponentReceipt{
			Component: "somewhere", Version: "dev-20261226T000000Z-aaaaaaa", Commit: "aaaaaaa",
			Channel: ChannelLocal, DevOverride: true,
		}); err != nil {
			t.Fatal(err)
		}
		if err := WriteComponentReceipt(home, ComponentReceipt{
			Component: "swd", Version: "dev-20261226T000000Z-aaaaaaa", Commit: "aaaaaaa",
			Channel: ChannelLocal, DevOverride: true,
		}); err != nil {
			t.Fatal(err)
		}

		probes := 0
		mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) {
			probes++
			if probes <= 2 {
				return &DaemonRunning{Daemon: "d1", Epoch: 1, Serving: 1, API: kernel.APIRange{Min: 8, Max: 8}}, nil
			}
			return &DaemonRunning{Daemon: "d1", Epoch: 2, Serving: 2, API: kernel.APIRange{Min: 8, Max: 8}}, nil
		}
		mgr.GiveWayDaemon = func(context.Context, string, string) error { return nil }
		mgr.RestartSiblings = func(context.Context) ([]SiblingRestartResult, error) {
			return []SiblingRestartResult{{Unit: artifactCacheSystemdUnit, Action: "failed", Err: "boom"}},
				errors.New("failed to restart sibling unit sw-artifact-cache.service: boom")
		}

		_, err := mgr.InstallWithOptions(context.Background(), InstallOptions{ApplyDaemon: true})
		var coded *clierror.Error
		if !errors.As(err, &coded) || coded.Code != siblingRestartFailedCode {
			t.Fatalf("expected %s, got %v", siblingRestartFailedCode, err)
		}

		// dev-override.json must be cleared for the newly active signed release.
		if _, statErr := os.Stat(mgr.devOverridePath()); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected dev-override.json cleared after sibling restart failure on signed release, err=%v", statErr)
		}

		// Receipts must match the newly active v1.2.0 release.
		for _, comp := range []string{"somewhere", "swd"} {
			recRaw, readErr := os.ReadFile(filepath.Join(ComponentReceiptsDir(home), comp+".json"))
			if readErr != nil {
				t.Fatalf("expected %s.json receipt: %v", comp, readErr)
			}
			var rec ComponentReceipt
			if unmarshalErr := json.Unmarshal(recRaw, &rec); unmarshalErr != nil {
				t.Fatalf("invalid %s.json: %v", comp, unmarshalErr)
			}
			if rec.Version != "v1.2.0" || rec.DevOverride {
				t.Fatalf("expected %s receipt reconciled to v1.2.0, got %+v", comp, rec)
			}
		}

		raw, readErr := os.ReadFile(mgr.updateStatePath())
		if readErr != nil {
			t.Fatalf("expected update-state.json on failure: %v", readErr)
		}
		var state UpdateState
		if err := json.Unmarshal(raw, &state); err != nil {
			t.Fatalf("invalid update-state.json: %v", err)
		}
		if state.State != StateError || state.Error == nil || state.Error.Reason != siblingRestartFailedCode {
			t.Fatalf("unexpected update-state.json: %+v", state)
		}
	})

	t.Run("local build sibling restart failure writes dev-override and updates receipts", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		dist, keyed := localBuild(t, "abcdef123456", "darwin-arm64")
		if err := os.WriteFile(filepath.Join(dist, "darwin-arm64", "swd"), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		mgr := localManager(home, keyed)
		mgr.Runner = &checkStoreOKRunner{inner: keyed}
		mgr.DiskAvailable = func(string) (uint64, error) { return 1 << 30, nil }
		probes := 0
		mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) {
			probes++
			if probes <= 2 {
				return &DaemonRunning{Daemon: "d1", Epoch: 1, Serving: 1, API: kernel.APIRange{Min: 8, Max: 8}}, nil
			}
			return &DaemonRunning{Daemon: "d1", Epoch: 2, Serving: 2, API: kernel.APIRange{Min: 8, Max: 8}}, nil
		}
		mgr.GiveWayDaemon = func(context.Context, string, string) error { return nil }
		mgr.RestartSiblings = func(context.Context) ([]SiblingRestartResult, error) {
			return []SiblingRestartResult{{Unit: artifactCacheLaunchdLabel, Action: "failed", Err: "boom"}},
				errors.New("failed to restart sibling LaunchAgent: boom")
		}

		_, err := mgr.InstallLocalWithOptions(context.Background(), dist, InstallOptions{ApplyDaemon: true, ReturnChannel: ChannelBeta})
		var coded *clierror.Error
		if !errors.As(err, &coded) || coded.Code != siblingRestartFailedCode {
			t.Fatalf("expected %s, got %v", siblingRestartFailedCode, err)
		}

		lease, ok, readErr := readDevOverrideFileUnder(home, mgr.devOverridePath())
		if readErr != nil || !ok || !lease.Active || lease.Commit != "abcdef123456" || lease.ReturnChannel != ChannelBeta {
			t.Fatalf("expected dev-override.json written for local build on sibling failure, lease=%+v ok=%v err=%v", lease, ok, readErr)
		}
		recRaw, readErr := os.ReadFile(filepath.Join(ComponentReceiptsDir(home), "somewhere.json"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		var rec ComponentReceipt
		if err := json.Unmarshal(recRaw, &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Channel != ChannelLocal || !rec.DevOverride || rec.Commit != "abcdef123456" {
			t.Fatalf("expected somewhere receipt updated for local build, got %+v", rec)
		}
	})
}

type checkStoreOKRunner struct {
	inner runner.Runner
}

func (r *checkStoreOKRunner) Run(ctx context.Context, cmd runner.Command) (runner.Result, error) {
	if len(cmd.Args) > 0 && (cmd.Args[0] == "--check-store" || cmd.Args[0] == "--version") {
		return runner.Result{}, nil
	}
	return r.inner.Run(ctx, cmd)
}

func (r *checkStoreOKRunner) Replace(cmd runner.Command) error {
	return r.inner.Replace(cmd)
}
