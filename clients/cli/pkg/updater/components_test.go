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
)

func TestDevOverrideLeaseWritePreserveAndClear(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	now := time.Date(2026, 12, 27, 12, 30, 0, 0, time.UTC)
	dist, keyed := localBuild(t, "abcdef123456", "darwin-arm64")
	for _, name := range []string{"sw", "swd"} {
		if err := os.WriteFile(filepath.Join(dist, "darwin-arm64", name), []byte("#!/bin/sh\n# "+name+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mgr := localManager(home, keyed)
	mgr.Clock = fixedClock{now: now}
	mgr.DiskAvailable = func(string) (uint64, error) { return 1 << 30, nil }

	res, err := mgr.InstallLocalWithOptions(context.Background(), dist, InstallOptions{ReturnChannel: "local"})
	if err != nil {
		t.Fatalf("InstallLocalWithOptions: %v", err)
	}
	if res.DevOverride == nil || !res.DevOverride.Active || res.DevOverride.ReturnChannel != ChannelCanary {
		t.Fatalf("expected dev override lease defaulting to canary, got %+v", res.DevOverride)
	}

	leasePath := filepath.Join(mgr.installRoot(), DevOverrideFilename)
	lease, ok, err := readDevOverrideFile(leasePath)
	if err != nil || !ok || !lease.Active || lease.Commit != "abcdef123456" || lease.ReturnChannel != ChannelCanary {
		t.Fatalf("unexpected dev-override.json: lease=%+v ok=%v err=%v", lease, ok, err)
	}

	// clearStaged must NOT delete dev-override.json.
	if err := os.WriteFile(mgr.stagedPath(), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	mgr.clearStaged()
	if _, err := os.Stat(leasePath); err != nil {
		t.Fatalf("clearStaged removed dev-override.json: %v", err)
	}

	// Check receipts written for local activation.
	recRaw, err := os.ReadFile(filepath.Join(ComponentReceiptsDir(home), "somewhere.json"))
	if err != nil {
		t.Fatalf("expected somewhere.json receipt: %v", err)
	}
	var rec ComponentReceipt
	if err := json.Unmarshal(recRaw, &rec); err != nil {
		t.Fatalf("decode somewhere.json: %v", err)
	}
	if rec.SchemaVersion != 1 || !rec.DevOverride || rec.Channel != ChannelLocal || rec.ServiceUnit != "" || !strings.HasPrefix(rec.BinarySHA256, "sha256:") {
		t.Fatalf("unexpected somewhere receipt: %+v", rec)
	}

	// Explicit beta return channel is preserved.
	resBeta, err := mgr.InstallLocalWithOptions(context.Background(), dist, InstallOptions{ReturnChannel: ChannelBeta})
	if err != nil {
		t.Fatalf("InstallLocalWithOptions beta: %v", err)
	}
	if resBeta.DevOverride == nil || resBeta.DevOverride.ReturnChannel != ChannelBeta {
		t.Fatalf("expected beta return channel, got %+v", resBeta.DevOverride)
	}

	// Activating a non-local signed release clears dev-override.json.
	signer := newTestSigner(t, "release@example.com")
	roots, src := fullManifestSource(t, "v1.3.0", signer)
	mgr.Source = src
	mgr.TrustRoots = roots
	mgr.Runner = &argRunner{}
	signedRes, err := mgr.InstallWithOptions(context.Background(), InstallOptions{Channel: ChannelStable})
	if err != nil {
		t.Fatalf("signed install failed: %v", err)
	}
	if !signedRes.ClearedDevOverride || signedRes.DevOverride != nil {
		t.Fatalf("expected ClearedDevOverride=true, got %+v", signedRes)
	}
	if _, err := os.Stat(leasePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dev-override.json should be removed, err=%v", err)
	}

	// Non-local receipt sets dev_override: false and writes swd.json too.
	swdRaw, err := os.ReadFile(filepath.Join(ComponentReceiptsDir(home), "swd.json"))
	if err != nil {
		t.Fatalf("expected swd.json receipt: %v", err)
	}
	var swdRec ComponentReceipt
	if err := json.Unmarshal(swdRaw, &swdRec); err != nil {
		t.Fatalf("decode swd.json: %v", err)
	}
	if swdRec.SchemaVersion != 1 || swdRec.Component != "swd" || swdRec.DevOverride || swdRec.ServiceUnit != daemonLaunchdLabel || !strings.HasPrefix(swdRec.BinarySHA256, "sha256:") {
		t.Fatalf("unexpected swd receipt: %+v", swdRec)
	}
}

func TestWriteComponentReceiptRejectsInvalidNames(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`} {
		if err := WriteComponentReceipt(home, ComponentReceipt{Component: bad}); err == nil {
			t.Errorf("expected error for invalid component name %q", bad)
		}
	}
}

func TestScanLocalVersionsDetectionAndPrecedence(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)

	localBin := filepath.Join(home, ".local", "bin")
	shadowBin := filepath.Join(t.TempDir(), "shadow-bin")
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(shadowBin, 0o755); err != nil {
		t.Fatal(err)
	}
	writeExec := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	writeExec(filepath.Join(localBin, "sw"))
	writeExec(filepath.Join(localBin, "swd"))
	writeExec(filepath.Join(localBin, "plugged-in-agent"))
	// Earlier shadow binary for sw, different file.
	writeExec(filepath.Join(shadowBin, "sw"))
	// Earlier symlink to the exact same swd binary (must NOT count as shadow).
	if err := os.Symlink(filepath.Join(localBin, "swd"), filepath.Join(shadowBin, "swd")); err != nil {
		t.Fatal(err)
	}

	// Write receipts: somewhere (dev_override + shadow + stale running => restart_pending wins preserving metadata),
	// swd (ok + 2nd running hash stale => restart_pending),
	// somewhere-desktop (dev_override stays dev_override),
	// sw-artifact-cache (ok + stale => restart_pending).
	if err := WriteComponentReceipt(home, ComponentReceipt{
		Component: "somewhere", Version: "dev-1", Commit: "1111111", Channel: ChannelLocal,
		DevOverride: true, InstalledPath: filepath.Join(localBin, "sw"), BinarySHA256: "sha256:aaa",
		InstalledAt: now.Add(-10 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if err := WriteComponentReceipt(home, ComponentReceipt{
		Component: "swd", Version: "v1.0.0", Commit: "2222222", Channel: ChannelCanary,
		DevOverride: false, InstalledPath: filepath.Join(localBin, "swd"), BinarySHA256: "sha256:bbb",
		InstalledAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if err := WriteComponentReceipt(home, ComponentReceipt{
		Component: "sw-artifact-cache", Version: "v1.0.0", Commit: "2222222", Channel: ChannelCanary,
		DevOverride: false, InstalledPath: filepath.Join(localBin, "swd"), BinarySHA256: "sha256:bbb",
		ServiceUnit: artifactCacheLaunchdLabel, InstalledAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if err := WriteComponentReceipt(home, ComponentReceipt{
		Component: "somewhere-desktop", Version: "0.2.0", Commit: "3333333", Channel: ChannelCanary,
		DevOverride: true, InstalledPath: "/Applications/Somewhere.app/Contents/MacOS/somewhere-desktop",
		BinarySHA256: "sha256:ccc", InstalledAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	// Corrupt schema receipt must emit error row, not be silently discarded.
	badSchemaPath := filepath.Join(ComponentReceiptsDir(home), "bad-schema.json")
	if err := os.WriteFile(badSchemaPath, []byte(`{"schema_version":2,"component":"bad-schema","version":"1.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Bundle with REAL generation-file layout (.current is a regular file containing 64-hex digest).
	digest := strings.Repeat("a", 64)
	boatDir := filepath.Join(home, ".local", "state", "somewhere", "bundles", "sw-kind-boat")
	boatGenDir := filepath.Join(boatDir, digest)
	if err := os.MkdirAll(boatGenDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(boatDir, ".current"), []byte(digest+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(boatGenDir, "manifest.json"), []byte(`{"version":"0.4.0","commit":"4444444","channel":"canary"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(boatGenDir, "install.json"), []byte(`{"executable":"boat-provider","executable_sha256":"ddd"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Legacy flat bundle layout (<id>/manifest.json directly).
	legacyDir := filepath.Join(home, ".local", "state", "somewhere", "bundles", "legacy-bundle")
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "manifest.json"), []byte(`{"version":"0.1.0","commit":"5555555","channel":"stable"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Traversal bundle .current must produce error row.
	badBundleDir := filepath.Join(home, ".local", "state", "somewhere", "bundles", "bad-bundle")
	if err := os.MkdirAll(badBundleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badBundleDir, ".current"), []byte("../escape"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write dev-override.json so somewhere gets return_channel.
	if err := os.MkdirAll(InstallRoot(home), 0o755); err != nil {
		t.Fatal(err)
	}
	leaseBytes, _ := json.Marshal(DevOverride{
		SchemaVersion: 1, Active: true, Version: "dev-1", Commit: "1111111",
		InstalledAt: now.Add(-10 * time.Minute).Format(time.RFC3339), ReturnChannel: ChannelCanary,
	})
	if err := os.WriteFile(filepath.Join(InstallRoot(home), DevOverrideFilename), leaseBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// Add a shadowed swd receipt check via another binary name with no stale process:
	if err := WriteComponentReceipt(home, ComponentReceipt{
		Component: "plugged-in-agent", Version: "1.0.0", Commit: "6666666", Channel: ChannelStable,
		InstalledPath: filepath.Join(localBin, "plugged-in-agent"), BinarySHA256: "sha256:fff",
	}); err != nil {
		t.Fatal(err)
	}
	writeExec(filepath.Join(shadowBin, "plugged-in-agent"))

	rows, err := ScanLocalVersions(ScanVersionsOptions{
		HomeDir:  home,
		HostName: "test-host",
		PathEnv:  shadowBin + string(os.PathListSeparator) + localBin,
		Now:      func() time.Time { return now },
		RunningBinaryHashes: func() map[string][]string {
			return map[string][]string{
				"somewhere":         {"sha256:stale-sw"},
				"swd":               {"sha256:bbb", "sha256:stale-old"},
				"somewhere-desktop": {"sha256:ccc"},
				"sw-artifact-cache": {"sha256:old-cache"},
			}
		},
	})
	if err != nil {
		t.Fatalf("ScanLocalVersions: %v", err)
	}

	byComp := make(map[string]ComponentVersionRow, len(rows))
	for _, r := range rows {
		byComp[r.Component] = r
	}

	// Precedence: error > restart_pending > path_shadow > dev_override > ok.
	swRow := byComp["somewhere"]
	if swRow.State != VersionStateRestartPending || swRow.ShadowPath != filepath.Join(shadowBin, "sw") || !swRow.DevOverride || swRow.ReturnChannel != ChannelCanary {
		t.Fatalf("expected somewhere restart_pending preserving ShadowPath/DevOverride/ReturnChannel, got %+v", swRow)
	}
	swdRow := byComp["swd"]
	if swdRow.State != VersionStateRestartPending || swdRow.RunningSHA256 != "sha256:stale-old" || swdRow.ShadowPath != "" {
		t.Fatalf("expected swd restart_pending from 2nd stale hash, got %+v", swdRow)
	}
	cacheRow := byComp["sw-artifact-cache"]
	if cacheRow.State != VersionStateRestartPending || cacheRow.RunningSHA256 != "sha256:old-cache" {
		t.Fatalf("expected sw-artifact-cache restart_pending, got %+v", cacheRow)
	}
	agentRow := byComp["plugged-in-agent"]
	if agentRow.State != VersionStatePathShadow || agentRow.ShadowPath != filepath.Join(shadowBin, "plugged-in-agent") {
		t.Fatalf("expected plugged-in-agent path_shadow, got %+v", agentRow)
	}
	deskRow := byComp["somewhere-desktop"]
	if deskRow.State != VersionStateDevOverride || deskRow.Age != "2h" {
		t.Fatalf("expected somewhere-desktop dev_override age=2h, got %+v", deskRow)
	}
	badSchema := byComp["bad-schema"]
	if badSchema.State != VersionStateError || !strings.Contains(badSchema.Detail, "schema_version") {
		t.Fatalf("expected bad-schema error row, got %+v", badSchema)
	}
	bundleRow, ok := byComp["sw-kind-boat"]
	if !ok || bundleRow.Kind != "bundle" || bundleRow.Version != "0.4.0" || bundleRow.BinarySHA256 != "sha256:ddd" {
		t.Fatalf("unexpected generation bundle row: %+v ok=%v", bundleRow, ok)
	}
	legacyRow, ok := byComp["legacy-bundle"]
	if !ok || legacyRow.Kind != "bundle" || legacyRow.Version != "0.1.0" {
		t.Fatalf("unexpected legacy flat bundle row: %+v ok=%v", legacyRow, ok)
	}
	badBundle, ok := byComp["bad-bundle"]
	if !ok || badBundle.State != VersionStateError {
		t.Fatalf("expected traversal bundle error row, got %+v ok=%v", badBundle, ok)
	}

	// Verify unmanaged companion detection when receipt absent.
	if err := os.Remove(filepath.Join(ComponentReceiptsDir(home), "plugged-in-agent.json")); err != nil {
		t.Fatal(err)
	}
	rows2, err := ScanLocalVersions(ScanVersionsOptions{
		HomeDir:             home,
		HostName:            "test-host",
		PathEnv:             localBin,
		Now:                 func() time.Time { return now },
		RunningBinaryHashes: func() map[string][]string { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	foundUnmanaged := false
	for _, r := range rows2 {
		if r.Component == "plugged-in-agent" && r.Kind == "unmanaged" && r.State == VersionStateOK {
			foundUnmanaged = true
		}
	}
	if !foundUnmanaged {
		t.Fatalf("expected unmanaged plugged-in-agent row, got %+v", rows2)
	}
}

func TestFreshSwdWithStaleArtifactCacheFlagsOnlyCache(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	for _, rec := range []ComponentReceipt{
		{Component: "swd", Version: "v1.0.0", Commit: "aaa", Channel: ChannelCanary, BinarySHA256: "sha256:fresh"},
		{Component: "sw-artifact-cache", Version: "v1.0.0", Commit: "aaa", Channel: ChannelCanary, BinarySHA256: "sha256:fresh", ServiceUnit: artifactCacheSystemdUnit},
	} {
		if err := WriteComponentReceipt(home, rec); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := ScanLocalVersions(ScanVersionsOptions{
		HomeDir:  home,
		HostName: "linux-box",
		RunningBinaryHashes: func() map[string][]string {
			return map[string][]string{
				"swd":               {"sha256:fresh"},
				"sw-artifact-cache": {"sha256:stale-cache"},
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	byComp := make(map[string]ComponentVersionRow, len(rows))
	for _, r := range rows {
		byComp[r.Component] = r
	}
	if byComp["swd"].State != VersionStateOK {
		t.Fatalf("expected swd ok, got %+v", byComp["swd"])
	}
	if byComp["sw-artifact-cache"].State != VersionStateRestartPending {
		t.Fatalf("expected sw-artifact-cache restart_pending, got %+v", byComp["sw-artifact-cache"])
	}
}

func TestMatchRunningTargetLsofAndBuildDiff(t *testing.T) {
	t.Parallel()
	if got := matchRunningTargetArgs("swd", []string{"/home/u/.local/bin/swd", "--serve-artifacts", "--port", "9090"}); got != "sw-artifact-cache" {
		t.Fatalf("expected sw-artifact-cache, got %q", got)
	}
	if got := matchRunningTargetArgs("swd", []string{"/home/u/.local/bin/swd", "--serve"}); got != "swd" {
		t.Fatalf("expected swd, got %q", got)
	}
	lsofOut := "p1234\nftxt\nn/Users/me/.local/share/somewhere/releases/v0.9.0-abc/darwin-arm64/swd\nftxt\nn/usr/lib/dyld\n"
	if got := parseLsofTxtPath(lsofOut, "swd"); got != "/Users/me/.local/share/somewhere/releases/v0.9.0-abc/darwin-arm64/swd" {
		t.Fatalf("unexpected lsof txt path: %q", got)
	}
	if !runningDaemonBuildDiffers("swd v0.9.0 abcdef12", "v1.0.0", "99999999") {
		t.Fatalf("expected build mismatch to be detected")
	}
	if runningDaemonBuildDiffers("swd v1.0.0 abcdef12", "v1.0.0", "abcdef123456") {
		t.Fatalf("expected matching build and commit prefix not to differ")
	}
}

func TestStrictDevOverrideAndBoundedRegularReads(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"empty object":         `{}`,
		"bad schema_version":   `{"schema_version":2,"active":false}`,
		"missing active":       `{"schema_version":1,"version":"v1","commit":"abc","return_channel":"stable"}`,
		"active empty version": `{"schema_version":1,"active":true,"version":"","commit":"abc","return_channel":"stable"}`,
		"active empty commit":  `{"schema_version":1,"active":true,"version":"v1","commit":"","return_channel":"stable"}`,
		"active local channel": `{"schema_version":1,"active":true,"version":"v1","commit":"abc","return_channel":"local"}`,
		"active bogus channel": `{"schema_version":1,"active":true,"version":"v1","commit":"abc","return_channel":"nightly"}`,
		"corrupt json":         `{broken`,
	} {
		if _, err := parseDevOverride([]byte(raw)); err == nil {
			t.Errorf("%s: expected error for %s", name, raw)
		}
	}
	if _, err := parseDevOverride([]byte(`{"schema_version":1,"active":false}`)); err != nil {
		t.Fatalf("expected valid inactive lease: %v", err)
	}

	// Normalization contract: "" -> stable, local -> canary, beta -> beta, canary -> canary.
	for _, tc := range []struct{ in, want string }{
		{"", ChannelStable},
		{ChannelLocal, ChannelCanary},
		{ChannelBeta, ChannelBeta},
		{ChannelCanary, ChannelCanary},
		{ChannelStable, ChannelStable},
	} {
		if got := normalizeReturnChannel(tc.in); got != tc.want {
			t.Fatalf("normalizeReturnChannel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Ancestor symlink refusal and >64KiB refusal.
	home := t.TempDir()
	realDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".local", "share"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, filepath.Join(home, ".local", "share", "somewhere")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, DevOverrideFilename), []byte(`{"schema_version":1,"active":false}`), 0o644); err != nil {
		t.Fatal(err)
	}
	rows, err := ScanLocalVersions(ScanVersionsOptions{
		HomeDir:             home,
		RunningBinaryHashes: func() map[string][]string { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Component != "dev-override" || rows[0].State != VersionStateError {
		t.Fatalf("expected symlink dev-override error row, got %+v", rows)
	}

	// Oversized file (>64 KiB) refused.
	home2 := t.TempDir()
	bigPath := filepath.Join(InstallRoot(home2), DevOverrideFilename)
	if err := os.MkdirAll(filepath.Dir(bigPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bigPath, make([]byte, MaxStateFileBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedRegularFile(home2, bigPath, MaxStateFileBytes); err == nil {
		t.Fatalf("expected oversized file to be rejected")
	}
}

func TestManualRollbackSyncsReceiptsAndDevOverride(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	dist, keyed := localBuild(t, "abcdef123456", "darwin-arm64")
	for _, name := range []string{"sw", "swd"} {
		if err := os.WriteFile(filepath.Join(dist, "darwin-arm64", name), []byte("#!/bin/sh\n# "+name+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Create launchd plist so sw-artifact-cache.json receipt is also written.
	plist := filepath.Join(home, "Library", "LaunchAgents", artifactCacheLaunchdLabel+".plist")
	if err := os.MkdirAll(filepath.Dir(plist), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}

	mgr := localManager(home, keyed)
	mgr.DiskAvailable = func(string) (uint64, error) { return 1 << 30, nil }

	// 1. Install local build -> dev-override.json active.
	localRes, err := mgr.InstallLocalWithOptions(context.Background(), dist, InstallOptions{ReturnChannel: ChannelBeta})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(ComponentReceiptsDir(home), "sw-artifact-cache.json")); err != nil {
		t.Fatalf("expected sw-artifact-cache.json receipt when unit file exists: %v", err)
	}

	// 2. Install signed beta release -> clears dev-override.json.
	signer := newTestSigner(t, "release@example.com")
	roots, src := fullManifestSource(t, "v2.0.0-beta.1", signer)
	mgr.Source = src
	mgr.TrustRoots = roots
	mgr.Runner = &argRunner{}
	if _, err := mgr.InstallWithOptions(context.Background(), InstallOptions{Channel: ChannelBeta}); err != nil {
		t.Fatal(err)
	}
	leasePath := filepath.Join(mgr.installRoot(), DevOverrideFilename)
	if _, err := os.Stat(leasePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected dev-override.json removed after signed install, err=%v", err)
	}

	// 3. Rollback signed beta -> local: restores dev-override.json with return_channel=beta + updates receipts.
	rb1, err := mgr.Rollback()
	if err != nil {
		t.Fatalf("rollback signed -> local: %v", err)
	}
	if rb1.DevOverride == nil || !rb1.DevOverride.Active || rb1.DevOverride.Version != localRes.Version || rb1.DevOverride.ReturnChannel != ChannelBeta {
		t.Fatalf("expected dev-override restored with return_channel=beta on rollback to local, got %+v", rb1)
	}
	lease, ok, err := readDevOverrideFileUnder(home, leasePath)
	if err != nil || !ok || !lease.Active || lease.Version != localRes.Version || lease.ReturnChannel != ChannelBeta {
		t.Fatalf("unexpected restored dev-override.json: lease=%+v ok=%v err=%v", lease, ok, err)
	}
	recRaw, err := os.ReadFile(filepath.Join(ComponentReceiptsDir(home), "somewhere.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec ComponentReceipt
	if err := json.Unmarshal(recRaw, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Version != localRes.Version || rec.Channel != ChannelLocal || !rec.DevOverride {
		t.Fatalf("unexpected receipt after rollback to local: %+v", rec)
	}

	// 4. Rollback local -> signed beta: clears dev-override.json + updates receipts.
	rb2, err := mgr.Rollback()
	if err != nil {
		t.Fatalf("rollback local -> signed: %v", err)
	}
	if !rb2.ClearedDevOverride || rb2.DevOverride != nil {
		t.Fatalf("expected ClearedDevOverride=true on rollback to signed, got %+v", rb2)
	}
	if _, err := os.Stat(leasePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected dev-override.json removed after rollback to signed, err=%v", err)
	}
	recRaw, err = os.ReadFile(filepath.Join(ComponentReceiptsDir(home), "somewhere.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(recRaw, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Version != "v2.0.0-beta.1" || rec.DevOverride {
		t.Fatalf("unexpected receipt after rollback to signed: %+v", rec)
	}
}

func TestLocalDevBuildDaemonVersionComparison(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)

	writeLocalSwd := func(t *testing.T, home string) {
		t.Helper()
		if err := WriteComponentReceipt(home, ComponentReceipt{
			Component:     "swd",
			Version:       "dev-20261227T123000Z-abcdef123456",
			Commit:        "abcdef123456",
			Channel:       ChannelLocal,
			DevOverride:   true,
			InstalledPath: filepath.Join(home, ".local", "bin", "swd"),
			BinarySHA256:  "sha256:match",
			InstalledAt:   now.Add(-5 * time.Minute).Format(time.RFC3339),
		}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("healthy dev-install timestamp difference stays dev_override", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		writeLocalSwd(t, home)
		rows, err := ScanLocalVersions(ScanVersionsOptions{
			HomeDir:            home,
			HostName:           "mac",
			Now:                func() time.Time { return now },
			RunningDaemonBuild: "swd dev-20261226T090000Z-abcdef12 abcdef12",
			RunningBinaryHashes: func() map[string][]string {
				return map[string][]string{"swd": {"sha256:match"}}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].State != VersionStateDevOverride {
			t.Fatalf("expected healthy local build to stay dev_override, got %+v", rows)
		}
	})

	t.Run("healthy dev-install with matching hash and non-dev swd version stays dev_override", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		writeLocalSwd(t, home)
		rows, err := ScanLocalVersions(ScanVersionsOptions{
			HomeDir:            home,
			HostName:           "mac",
			Now:                func() time.Time { return now },
			RunningDaemonBuild: "swd 0.1.0 abcdef12",
			RunningBinaryHashes: func() map[string][]string {
				return map[string][]string{"swd": {"sha256:match"}}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].State != VersionStateDevOverride {
			t.Fatalf("expected hash-verified local build with matching commit to stay dev_override, got %+v", rows)
		}
	})

	t.Run("stale local build with different hash triggers restart_pending", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		writeLocalSwd(t, home)
		rows, err := ScanLocalVersions(ScanVersionsOptions{
			HomeDir:            home,
			HostName:           "mac",
			Now:                func() time.Time { return now },
			RunningDaemonBuild: "swd dev-20261226T090000Z-abcdef12 abcdef12",
			RunningBinaryHashes: func() map[string][]string {
				return map[string][]string{"swd": {"sha256:stale"}}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].State != VersionStateRestartPending {
			t.Fatalf("expected stale hash to trigger restart_pending, got %+v", rows)
		}
	})

	t.Run("stale local build with different commit triggers restart_pending", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		writeLocalSwd(t, home)
		rows, err := ScanLocalVersions(ScanVersionsOptions{
			HomeDir:            home,
			HostName:           "mac",
			Now:                func() time.Time { return now },
			RunningDaemonBuild: "swd dev-20261226T090000Z-11111111 11111111",
			RunningBinaryHashes: func() map[string][]string {
				return map[string][]string{"swd": {"sha256:match"}}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].State != VersionStateRestartPending {
			t.Fatalf("expected different commit to trigger restart_pending, got %+v", rows)
		}
	})

	t.Run("runningDaemonBuildDiffers signed vs local edge cases", func(t *testing.T) {
		t.Parallel()
		if !runningDaemonBuildDiffers("swd v1.0.0 abcdef12", "v1.0.1", "abcdef123456") {
			t.Fatal("signed release version mismatch must trigger restart_pending even on same commit")
		}
		if !runningDaemonBuildDiffers("swd dev-20261226T090000Z-11111111 unknown", "dev-20261227T123000Z-abcdef123456", "abcdef123456") {
			t.Fatal("local dev version commit suffix mismatch must trigger restart_pending")
		}
		if runningDaemonBuildDiffers("swd dev-20261226T090000Z-abcdef12 abcdef12", "dev-20261227T123000Z-abcdef123456", "abcdef123456") {
			t.Fatal("local dev builds with matching commits and different timestamps must not differ")
		}
	})
}

func TestBundleGenerationsLayoutDiscovery(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	bundlesRoot := filepath.Join(home, ".local", "state", "somewhere", "bundles")

	hexDigest := strings.Repeat("b", 64)
	genBundle := filepath.Join(bundlesRoot, "sw-kind-gen")
	genDir := filepath.Join(genBundle, "generations", hexDigest)
	if err := os.MkdirAll(genDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(genBundle, ".current"), []byte("generations/"+hexDigest+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(genDir, "manifest.json"), []byte(`{"version":"0.5.0","commit":"5555555","channel":"canary"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	prefixedDigest := "sha256-" + strings.Repeat("c", 64)
	prefixedBundle := filepath.Join(bundlesRoot, "sw-kind-prefixed")
	prefixedDir := filepath.Join(prefixedBundle, "generations", prefixedDigest)
	if err := os.MkdirAll(prefixedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prefixedBundle, ".current"), []byte("generations/"+prefixedDigest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prefixedDir, "manifest.json"), []byte(`{"version":"0.6.0","commit":"6666666","channel":"beta"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	for name, ptr := range map[string]string{
		"bad-traversal": "generations/../escape",
		"bad-extra":     "generations/" + hexDigest + "/extra",
		"bad-nonhex":    "generations/not-a-digest",
	} {
		d := filepath.Join(bundlesRoot, name)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, ".current"), []byte(ptr), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Symlinked generations/ dir must be rejected.
	symBundle := filepath.Join(bundlesRoot, "bad-sym-generations")
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outside, hexDigest), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(symBundle, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(symBundle, "generations")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(symBundle, ".current"), []byte("generations/"+hexDigest), 0o600); err != nil {
		t.Fatal(err)
	}

	rows, err := ScanLocalVersions(ScanVersionsOptions{
		HomeDir:             home,
		HostName:            "test-host",
		RunningBinaryHashes: func() map[string][]string { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	byComp := make(map[string]ComponentVersionRow, len(rows))
	for _, r := range rows {
		byComp[r.Component] = r
	}
	if r := byComp["sw-kind-gen"]; r.Kind != "bundle" || r.Version != "0.5.0" || r.State != VersionStateOK {
		t.Fatalf("expected valid generations/<hex> bundle row, got %+v", r)
	}
	if r := byComp["sw-kind-prefixed"]; r.Kind != "bundle" || r.Version != "0.6.0" || r.State != VersionStateOK {
		t.Fatalf("expected valid generations/sha256-<hex> bundle row, got %+v", r)
	}
	for _, bad := range []string{"bad-traversal", "bad-extra", "bad-nonhex", "bad-sym-generations"} {
		if r := byComp[bad]; r.State != VersionStateError {
			t.Fatalf("expected %s to report error, got %+v", bad, r)
		}
	}
}

func TestLegacyRollbackReconcilesReceiptsAndDevOverride(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	legacyForge := filepath.Join(home, ".local", "share", ProductDirectory, "versions", "v0.9.0", "darwin-arm64", "forge")
	if err := os.MkdirAll(filepath.Dir(legacyForge), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyForge, []byte("legacy-v0.9.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(legacyForge, filepath.Join(binDir, "somewhere")); err != nil {
		t.Fatal(err)
	}

	// Plant the macOS artifact-cache plist so the initial full local install writes
	// somewhere.json, swd.json, and sw-artifact-cache.json receipts.
	launchAgents := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(launchAgents, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(launchAgents, artifactCacheLaunchdLabel+".plist"), []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}

	dist, keyed := localBuild(t, "abcdef123456", "darwin-arm64")
	if err := os.WriteFile(filepath.Join(dist, "darwin-arm64", "swd"), []byte("local-swd-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	mgr := localManager(home, keyed)
	mgr.DiskAvailable = func(string) (uint64, error) { return 1 << 30, nil }

	if _, err := mgr.InstallLocalWithOptions(context.Background(), dist, InstallOptions{ReturnChannel: ChannelBeta}); err != nil {
		t.Fatal(err)
	}
	leasePath := filepath.Join(mgr.installRoot(), DevOverrideFilename)
	if _, err := os.Stat(leasePath); err != nil {
		t.Fatalf("expected dev-override.json before rollback: %v", err)
	}
	for _, comp := range []string{"somewhere.json", "swd.json", "sw-artifact-cache.json"} {
		if _, err := os.Stat(filepath.Join(ComponentReceiptsDir(home), comp)); err != nil {
			t.Fatalf("expected %s before legacy rollback: %v", comp, err)
		}
	}

	rb, err := mgr.Rollback()
	if err != nil {
		t.Fatalf("rollback Stage 0 local -> legacy failed: %v", err)
	}
	if rb.Version != "v0.9.0" || !rb.ClearedDevOverride {
		t.Fatalf("expected legacy rollback v0.9.0 clearing dev-override, got %+v", rb)
	}
	if _, err := os.Stat(leasePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected dev-override.json cleared on legacy rollback, err=%v", err)
	}
	for _, obsolete := range []string{"swd.json", "sw-artifact-cache.json"} {
		if _, err := os.Stat(filepath.Join(ComponentReceiptsDir(home), obsolete)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected obsolete receipt %s removed on CLI-only legacy rollback, err=%v", obsolete, err)
		}
	}
	recRaw, err := os.ReadFile(filepath.Join(ComponentReceiptsDir(home), "somewhere.json"))
	if err != nil {
		t.Fatalf("expected somewhere.json receipt after legacy rollback: %v", err)
	}
	var rec ComponentReceipt
	if err := json.Unmarshal(recRaw, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Version != "v0.9.0" || rec.DevOverride {
		t.Fatalf("unexpected receipt after legacy rollback: %+v", rec)
	}
}

func TestLegacyRollbackWithSwdRecordsTargetPath(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	legacyDir := filepath.Join(home, ".local", "share", "somewhere", "versions", "v0.9.1", "darwin-arm64")
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	legacyForge := filepath.Join(legacyDir, "somewhere")
	legacySwd := filepath.Join(legacyDir, "swd")
	if err := os.WriteFile(legacyForge, []byte("legacy-v0.9.1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacySwd, []byte("legacy-swd-v0.9.1"), 0o755); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(legacyForge, filepath.Join(binDir, "somewhere")); err != nil {
		t.Fatal(err)
	}
	launchAgents := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(launchAgents, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(launchAgents, artifactCacheLaunchdLabel+".plist"), []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}

	dist, keyed := localBuild(t, "abcdef123456", "darwin-arm64")
	if err := os.WriteFile(filepath.Join(dist, "darwin-arm64", "swd"), []byte("local-swd-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	mgr := localManager(home, keyed)
	mgr.DiskAvailable = func(string) (uint64, error) { return 1 << 30, nil }
	if _, err := mgr.InstallLocalWithOptions(context.Background(), dist, InstallOptions{ReturnChannel: ChannelBeta}); err != nil {
		t.Fatal(err)
	}
	rb, err := mgr.Rollback()
	if err != nil {
		t.Fatalf("rollback Stage 0 local -> legacy-with-swd failed: %v", err)
	}
	if rb.Version != "v0.9.1" || !rb.ClearedDevOverride {
		t.Fatalf("unexpected rollback result: %+v", rb)
	}
	for _, comp := range []string{"swd", "sw-artifact-cache"} {
		raw, err := os.ReadFile(filepath.Join(ComponentReceiptsDir(home), comp+".json"))
		if err != nil {
			t.Fatalf("expected %s.json receipt: %v", comp, err)
		}
		var rec ComponentReceipt
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Version != "v0.9.1" || rec.DevOverride || rec.InstalledPath != legacySwd {
			t.Fatalf("unexpected %s receipt after legacy rollback: %+v (want InstalledPath=%q)", comp, rec, legacySwd)
		}
	}
}

func TestOpenRegularNoFollowRejectsSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.json")
	linkFile := filepath.Join(dir, "link.json")
	if err := os.WriteFile(realFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatal(err)
	}
	if f, err := openRegularNoFollow(linkFile); err == nil {
		_ = f.Close()
		t.Fatal("expected openRegularNoFollow to reject symlink")
	}
	f, err := openRegularNoFollow(realFile)
	if err != nil {
		t.Fatalf("expected openRegularNoFollow to accept regular file: %v", err)
	}
	_ = f.Close()
}
