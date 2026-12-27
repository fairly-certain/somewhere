package cli

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
)

func makeUnixSocketFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	// Keep the socket path on disk after closing by duplicating? Closing unlinks in Go's net.UnixListener!
	// Use SetUnlinkOnClose(false).
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = ln.Close()
}

func setupUninstallFixture(t *testing.T, goos string) (daemonSetup, *runner.Keyed, string) {
	t.Helper()
	home := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		home = resolved
	}
	keyed := &runner.Keyed{Replies: map[string]runner.KeyedReply{}}
	// Use a short socket path inside /tmp on macOS if home path is long, else inside stateDir.
	sockPath := filepath.Join(home, ".local", "state", "somewhere", "sw-api.sock")
	if len(sockPath) >= 100 {
		shortDir, err := os.MkdirTemp("", "swu")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
		sockPath = filepath.Join(shortDir, "sw-api.sock")
	}

	setup := daemonSetup{
		home:      home,
		goos:      goos,
		uid:       501,
		run:       keyed,
		self:      func() (string, error) { return filepath.Join(home, ".local", "bin", "somewhere"), nil },
		principal: func() (string, error) { return "owner@host", nil },
		socket:    sockPath,
	}

	installRoot := updater.InstallRoot(home)
	releasesDir := filepath.Join(installRoot, "releases", "v1.0.0-abc123456789", goos+"-arm64")
	if err := os.MkdirAll(releasesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(releasesDir, "somewhere"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(releasesDir, "swd"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(installRoot, "releases", "v1.0.0-abc123456789"), filepath.Join(installRoot, "current")); err != nil {
		t.Fatal(err)
	}

	// Managed symlinks + dangling managed forge link + unmanaged external sw binary.
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(installRoot, "current", goos+"-arm64", "somewhere"), filepath.Join(binDir, "somewhere")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(installRoot, "current", goos+"-arm64", "swd"), filepath.Join(binDir, "swd")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(installRoot, "releases", "gone", "forge"), filepath.Join(binDir, "forge")); err != nil {
		t.Fatal(err)
	}
	externalSW := filepath.Join(binDir, "sw")
	if err := os.WriteFile(externalSW, []byte("#!/bin/sh\necho external-sw\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// State and config data.
	if err := os.MkdirAll(setup.stateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(setup.store(), []byte("sqlite-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(setup.logPath(), []byte("log-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Join(home, ".config", "somewhere")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("[host]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(setup.approvalsPath(), []byte("- scope: user\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	makeUnixSocketFile(t, sockPath)

	if goos == "linux" {
		if err := os.MkdirAll(setup.unitDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, u := range []string{daemonSocketUnit, daemonServiceUnit, artifactCacheUnit} {
			if err := os.WriteFile(filepath.Join(setup.unitDir(), u), []byte("[Unit]\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			keyed.Replies["systemctl --user is-active "+u] = runner.Stdout("active\n")
			keyed.Replies["systemctl --user disable --now "+u] = runner.Stdout("")
		}
		keyed.Replies["systemctl --user disable --now swd.socket swd.service"] = runner.Stdout("")
		keyed.Replies["systemctl --user daemon-reload"] = runner.Stdout("")
	} else {
		agentsDir := filepath.Join(home, "Library", "LaunchAgents")
		if err := os.MkdirAll(agentsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, label := range []string{DaemonAgentLabel, artifactCacheLaunchdLabel, artifactCacheSwLaunchdLabel} {
			if err := os.WriteFile(filepath.Join(agentsDir, label+".plist"), []byte("<plist/>"), 0o600); err != nil {
				t.Fatal(err)
			}
			keyed.Replies["launchctl print gui/501/"+label] = runner.Stdout("gui/501/" + label + " = {\n\tstate = running\n}\n")
			keyed.Replies["launchctl bootout gui/501/"+label] = runner.Stdout("")
		}
	}

	return setup, keyed, externalSW
}

func TestFullUninstallLinuxPreservesStateAndExternalSW(t *testing.T) {
	setup, _, externalSW := setupUninstallFixture(t, "linux")

	report, err := setup.fullUninstall(context.Background(), false, false)
	if err != nil {
		t.Fatalf("uninstall failed: %v (report=%+v)", err, report)
	}
	if !report.VerifiedClean || len(report.Remaining) != 0 {
		t.Fatalf("expected verified clean, got %+v", report)
	}
	// Units, socket, managed links, and installRoot must be gone.
	for _, u := range []string{daemonSocketUnit, daemonServiceUnit, artifactCacheUnit} {
		if _, err := os.Lstat(filepath.Join(setup.unitDir(), u)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unit %s still exists: %v", u, err)
		}
	}
	if _, err := os.Lstat(setup.socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket still exists: %v", err)
	}
	for _, name := range []string{"somewhere", "swd", "forge"} {
		if _, err := os.Lstat(filepath.Join(setup.home, ".local", "bin", name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("managed symlink %s still exists: %v", name, err)
		}
	}
	if _, err := os.Lstat(updater.InstallRoot(setup.home)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("install root still exists: %v", err)
	}
	// Unmanaged external sw must survive.
	if b, err := os.ReadFile(externalSW); err != nil || !strings.Contains(string(b), "external-sw") {
		t.Fatalf("external sw was deleted or altered: err=%v bytes=%q", err, string(b))
	}
	// Default uninstall preserves store, config, and approvals.
	for _, kept := range []string{setup.store(), filepath.Join(setup.home, ".config", "somewhere", "config.toml"), setup.approvalsPath()} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("expected %s to be preserved: %v", kept, err)
		}
	}

	// Idempotent re-run succeeds cleanly with verified_clean: true.
	again, err := setup.fullUninstall(context.Background(), false, false)
	if err != nil || !again.VerifiedClean {
		t.Fatalf("idempotent re-run failed: err=%v report=%+v", err, again)
	}
}

func TestFullUninstallRemovesAllManagedCompanionsAndFlagsStraySymlink(t *testing.T) {
	setup, _, externalSW := setupUninstallFixture(t, "linux")
	installRoot := updater.InstallRoot(setup.home)
	binDir := filepath.Join(setup.home, ".local", "bin")

	companions := []string{"forged", "sw-netd", "sw-vpnd", "sw-broker", "sw-conform", "sw-machined"}
	for _, name := range companions {
		target := filepath.Join(installRoot, "current", "linux-arm64", name)
		if err := os.Symlink(target, filepath.Join(binDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	// External unmanaged symlink pointing outside installRoot must remain untouched.
	extLink := filepath.Join(binDir, "sw-netd-custom")
	if err := os.Symlink("/usr/local/bin/other-netd", extLink); err != nil {
		t.Fatal(err)
	}

	report, err := setup.fullUninstall(context.Background(), false, false)
	if err != nil {
		t.Fatalf("uninstall failed: %v (report=%+v)", err, report)
	}
	if !report.VerifiedClean || len(report.Remaining) != 0 {
		t.Fatalf("expected verified_clean=true, got %+v", report)
	}
	for _, name := range companions {
		if _, err := os.Lstat(filepath.Join(binDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("companion managed symlink %s still exists: %v", name, err)
		}
	}
	if _, err := os.Lstat(extLink); err != nil {
		t.Fatalf("external unmanaged symlink was removed: %v", err)
	}
	if _, err := os.Stat(externalSW); err != nil {
		t.Fatalf("external sw binary was removed: %v", err)
	}

	// Now plant a stray unrecognized symlink pointing into installRoot and verify
	// verifyUninstallClean catches it so verified_clean can NEVER be true.
	stray := filepath.Join(binDir, "sw-unknown-helper")
	if err := os.Symlink(filepath.Join(installRoot, "releases", "v1.0.0", "linux-arm64", "sw-unknown-helper"), stray); err != nil {
		t.Fatal(err)
	}
	again, err := setup.fullUninstall(context.Background(), false, false)
	if err == nil {
		t.Fatalf("expected error when stray managed symlink remains, got report=%+v", again)
	}
	if again.VerifiedClean {
		t.Fatalf("verified_clean must be false when stray managed symlink remains: %+v", again)
	}
	found := false
	for _, rem := range again.Remaining {
		if rem == stray {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected stray symlink %s in remaining=%v", stray, again.Remaining)
	}
}

func TestFullUninstallSystemdStopFailureFailsClosed(t *testing.T) {
	t.Run("active unit stop failure fails closed", func(t *testing.T) {
		setup, keyed, _ := setupUninstallFixture(t, "linux")
		keyed.Replies["systemctl --user is-active sw-artifact-cache.service"] = runner.Stdout("active\n")
		keyed.Replies["systemctl --user disable --now sw-artifact-cache.service"] = runner.KeyedReply{
			Result: runner.Result{Stderr: []byte("Failed to stop sw-artifact-cache.service: Unit is masked.\n"), ExitCode: 1},
			Err:    errors.New("exit status 1"),
		}

		report, err := setup.fullUninstall(context.Background(), false, false)
		if err == nil {
			t.Fatalf("expected error when stopping active systemd unit fails, got report=%+v", report)
		}
		if report.VerifiedClean {
			t.Fatalf("verified_clean must be false when systemd stop fails: %+v", report)
		}
		if !strings.Contains(err.Error(), "sw-artifact-cache.service") {
			t.Fatalf("expected error to name sw-artifact-cache.service, got: %v", err)
		}
		// Unit file must NOT have been deleted after a failed stop.
		if _, statErr := os.Lstat(filepath.Join(setup.unitDir(), artifactCacheUnit)); statErr != nil {
			t.Fatalf("expected unit file to remain after failed stop: %v", statErr)
		}
	})

	t.Run("inactive unit not loaded ignored cleanly", func(t *testing.T) {
		setup, keyed, _ := setupUninstallFixture(t, "linux")
		keyed.Replies["systemctl --user is-active sw-artifact-cache.service"] = runner.KeyedReply{
			Result: runner.Result{Stdout: []byte("inactive\n"), ExitCode: 3},
			Err:    errors.New("exit status 3"),
		}
		keyed.Replies["systemctl --user disable --now sw-artifact-cache.service"] = runner.KeyedReply{
			Result: runner.Result{Stderr: []byte("Unit sw-artifact-cache.service not loaded.\n"), ExitCode: 1},
			Err:    errors.New("exit status 1"),
		}

		report, err := setup.fullUninstall(context.Background(), false, false)
		if err != nil {
			t.Fatalf("expected unit-not-loaded absence on inactive unit to succeed, got: %v (report=%+v)", err, report)
		}
		if !report.VerifiedClean {
			t.Fatalf("expected verified_clean=true, got %+v", report)
		}
	})

	t.Run("active unit dbus disappearance fails closed", func(t *testing.T) {
		setup, keyed, _ := setupUninstallFixture(t, "linux")
		keyed.Replies["systemctl --user is-active sw-artifact-cache.service"] = runner.Stdout("active\n")
		keyed.Replies["systemctl --user disable --now sw-artifact-cache.service"] = runner.KeyedReply{
			Result: runner.Result{Stderr: []byte("Failed to connect to bus: No medium found\n"), ExitCode: 1},
			Err:    errors.New("exit status 1"),
		}

		report, err := setup.fullUninstall(context.Background(), false, false)
		if err == nil {
			t.Fatalf("expected error when D-Bus disappears after confirming active unit, got report=%+v", report)
		}
		if report.VerifiedClean {
			t.Fatalf("verified_clean must be false when D-Bus disappears on active unit: %+v", report)
		}
		if _, statErr := os.Lstat(filepath.Join(setup.unitDir(), artifactCacheUnit)); statErr != nil {
			t.Fatalf("expected unit file to remain after D-Bus failure on active unit: %v", statErr)
		}
	})

	t.Run("dbus unavailable on is-active still skipped", func(t *testing.T) {
		setup, keyed, _ := setupUninstallFixture(t, "linux")
		for _, u := range []string{daemonSocketUnit, daemonServiceUnit, artifactCacheUnit} {
			keyed.Replies["systemctl --user is-active "+u] = runner.KeyedReply{
				Result: runner.Result{Stderr: []byte("Failed to connect to bus: No medium found\n"), ExitCode: 1},
				Err:    errors.New("exit status 1"),
			}
		}
		keyed.Replies["systemctl --user daemon-reload"] = runner.KeyedReply{
			Result: runner.Result{Stderr: []byte("Failed to connect to bus: No medium found\n"), ExitCode: 1},
			Err:    errors.New("exit status 1"),
		}

		report, err := setup.fullUninstall(context.Background(), false, false)
		if err != nil {
			t.Fatalf("expected D-Bus unavailable during is-active to skip cleanly, got: %v (report=%+v)", err, report)
		}
		if !report.VerifiedClean {
			t.Fatalf("expected verified_clean=true, got %+v", report)
		}
	})
}

func TestFullUninstallMacOSLaunchAgents(t *testing.T) {
	setup, keyed, externalSW := setupUninstallFixture(t, "darwin")

	report, err := setup.fullUninstall(context.Background(), false, false)
	if err != nil {
		t.Fatalf("macOS uninstall failed: %v (report=%+v)", err, report)
	}
	if !report.VerifiedClean {
		t.Fatalf("expected verified_clean=true, got %+v", report)
	}
	agentsDir := filepath.Join(setup.home, "Library", "LaunchAgents")
	for _, label := range []string{DaemonAgentLabel, artifactCacheLaunchdLabel, artifactCacheSwLaunchdLabel} {
		if _, err := os.Lstat(filepath.Join(agentsDir, label+".plist")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("plist %s still exists: %v", label, err)
		}
	}
	var bootouts int
	for _, cmd := range keyed.Snapshot() {
		if cmd.Name == "launchctl" && len(cmd.Args) >= 1 && cmd.Args[0] == "bootout" {
			bootouts++
		}
	}
	if bootouts < 3 {
		t.Fatalf("expected 3 launchctl bootout calls, got %d (%+v)", bootouts, keyed.Snapshot())
	}
	if _, err := os.Lstat(setup.socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket still exists: %v", err)
	}
	if _, err := os.Stat(externalSW); err != nil {
		t.Fatalf("external sw deleted: %v", err)
	}
}

func TestFullUninstallPurgeState(t *testing.T) {
	setup, _, _ := setupUninstallFixture(t, "linux")

	report, err := setup.fullUninstall(context.Background(), true, false)
	if err != nil {
		t.Fatalf("purge uninstall failed: %v (report=%+v)", err, report)
	}
	if !report.VerifiedClean {
		t.Fatalf("expected verified_clean=true, got %+v", report)
	}
	for _, dir := range []string{updater.InstallRoot(setup.home), setup.stateDir(), filepath.Join(setup.home, ".config", "somewhere")} {
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s removed with --purge-state: %v", dir, err)
		}
	}
}

func TestFullUninstallDryRunMakesZeroMutations(t *testing.T) {
	setup, keyed, _ := setupUninstallFixture(t, "linux")

	report, err := setup.fullUninstall(context.Background(), true, true)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if !report.DryRun || len(report.RemovedUnits) == 0 || len(report.RemovedLinks) == 0 || len(report.RemovedDirs) == 0 {
		t.Fatalf("expected planned removals in dry-run, got %+v", report)
	}
	if len(keyed.Snapshot()) != 0 {
		t.Fatalf("dry-run invoked runner commands: %+v", keyed.Snapshot())
	}
	if _, err := os.Stat(filepath.Join(setup.unitDir(), daemonSocketUnit)); err != nil {
		t.Fatalf("dry-run removed unit: %v", err)
	}
	if _, err := os.Stat(setup.socket); err != nil {
		t.Fatalf("dry-run removed socket: %v", err)
	}
	if _, err := os.Stat(updater.InstallRoot(setup.home)); err != nil {
		t.Fatalf("dry-run removed install root: %v", err)
	}
}
