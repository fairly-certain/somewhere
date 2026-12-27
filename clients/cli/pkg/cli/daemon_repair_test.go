package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
)

func setupManagedRelease(t *testing.T, home, goos, versionDir string) (resolvedRelease, platformDir string) {
	t.Helper()
	installRoot := updater.InstallRoot(home)
	releasesDir := filepath.Join(installRoot, "releases")
	resolvedRelease = filepath.Join(releasesDir, versionDir)
	platformDir = filepath.Join(resolvedRelease, goos+"-"+runtime.GOARCH)
	if err := os.MkdirAll(platformDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, bin := range []string{"somewhere", "swd"} {
		p := filepath.Join(platformDir, bin)
		if err := os.WriteFile(p, []byte("#!/bin/sh\necho "+bin+" "+versionDir+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cur := filepath.Join(installRoot, "current")
	if err := os.Symlink(resolvedRelease, cur); err != nil {
		t.Fatal(err)
	}
	return resolvedRelease, platformDir
}

func makeBundleGen(t *testing.T, genDir, bundleID, ver, execName, execBody string, execMode os.FileMode) (manifestDigest, schemasDigest, execSHA, gen string) {
	t.Helper()
	if err := os.MkdirAll(genDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := json.Marshal(map[string]any{
		"bundle":     bundleID,
		"version":    ver,
		"executable": execName,
	})
	if err != nil {
		t.Fatal(err)
	}
	schemasBytes := []byte(`{"capabilities":{}}`)
	execBytes := []byte(execBody)
	sum := sha256.Sum256(execBytes)
	execSHA = hex.EncodeToString(sum[:])

	installBytes, err := json.Marshal(bundleInstallRecord{
		Executable:       execName,
		ExecutableSHA256: execSHA,
		Trust:            "trusted",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(genDir, "manifest.json"), manifestBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(genDir, "schemas.json"), schemasBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(genDir, "install.json"), installBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(genDir, execName), execBytes, execMode); err != nil {
		t.Fatal(err)
	}
	md, err := kernel.DigestOf(json.RawMessage(manifestBytes))
	if err != nil {
		t.Fatal(err)
	}
	sd, err := kernel.DigestOf(json.RawMessage(schemasBytes))
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest = string(md)
	schemasDigest = string(sd)
	gen, err = computeBundleGeneration(manifestDigest, execSHA)
	if err != nil {
		t.Fatal(err)
	}
	return manifestDigest, schemasDigest, execSHA, gen
}

func newTestRepairHome(t *testing.T, goos string) (daemonSetup, *runner.Keyed) {
	t.Helper()
	home := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		home = resolved
	}
	keyed := &runner.Keyed{Replies: map[string]runner.KeyedReply{}}
	if goos == "linux" {
		keyed.Replies["systemctl --user is-active swd.socket"] = runner.KeyedReply{Result: runner.Result{Stdout: []byte("inactive\n"), ExitCode: 3}, Err: errors.New("exit status 3")}
		keyed.Replies["systemctl --user is-active swd.service"] = runner.KeyedReply{Result: runner.Result{Stdout: []byte("inactive\n"), ExitCode: 3}, Err: errors.New("exit status 3")}
		keyed.Replies["systemctl --user is-enabled swd.socket"] = runner.KeyedReply{Result: runner.Result{Stdout: []byte("disabled\n"), ExitCode: 1}, Err: errors.New("exit status 1")}
		keyed.Replies["systemctl --user daemon-reload"] = runner.Stdout("")
		keyed.Replies["systemctl --user enable --now swd.socket"] = runner.Stdout("")
		keyed.Replies["systemctl --user enable swd.service"] = runner.Stdout("")
	} else {
		keyed.Replies["launchctl print gui/501/"+DaemonAgentLabel] = runner.KeyedReply{
			Result: runner.Result{Stderr: []byte(`Could not find service "` + DaemonAgentLabel + `"`), ExitCode: 113}, Err: errors.New("exit status 113"),
		}
		keyed.Replies["launchctl bootout gui/501/"+DaemonAgentLabel] = runner.Stdout("")
		keyed.Replies["launchctl bootstrap gui/501 "] = runner.Stdout("")
	}
	clock := &launchdClock{now: time.Date(2026, 12, 27, 17, 0, 0, 0, time.UTC)}
	setup := daemonSetup{
		home:      home,
		goos:      goos,
		uid:       501,
		run:       keyed,
		self:      func() (string, error) { return filepath.Join(home, ".local", "bin", "somewhere"), nil },
		principal: func() (string, error) { return "owner@host", nil },
		socket:    filepath.Join(home, ".local", "state", "somewhere", "sw-api.sock"),
		poll:      10 * time.Millisecond,
		wait:      2 * time.Second,
		now:       clock.Now,
		after:     clock.After,
	}
	return setup, keyed
}

func TestDaemonRepairSymlinksAndExternalSW(t *testing.T) {
	setup, _ := newTestRepairHome(t, "linux")
	_, platformDir := setupManagedRelease(t, setup.home, "linux", "v1.0.0-abc123456789")
	installRoot := updater.InstallRoot(setup.home)
	currentLink := filepath.Join(installRoot, "current")
	plat := setup.platform()

	binDir := filepath.Join(setup.home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Dangling somewhere symlink pointing into old release under installRoot.
	staleSomewhere := filepath.Join(installRoot, "releases", "v0.9.0-old", plat, "somewhere")
	if err := os.Symlink(staleSomewhere, filepath.Join(binDir, "somewhere")); err != nil {
		t.Fatal(err)
	}
	// Dangling swd symlink pointing into old daemon build.
	staleSwd := filepath.Join(installRoot, "daemons", "v0.9.0-old", "swd")
	if err := os.Symlink(staleSwd, filepath.Join(binDir, "swd")); err != nil {
		t.Fatal(err)
	}
	// Unmanaged external sw binary must NEVER be overwritten.
	extDir := filepath.Join(setup.home, "external-bin")
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		t.Fatal(err)
	}
	extSW := filepath.Join(binDir, "sw")
	if err := os.WriteFile(extSW, []byte("#!/bin/sh\necho external-sw\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	report, err := setup.repair(context.Background(), daemonRepairOptions{
		dryRun:  false,
		pathEnv: extDir + string(os.PathListSeparator) + binDir,
		now:     func() time.Time { return time.Date(2026, 12, 27, 17, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("unexpected repair error: %v (report=%+v)", err, report)
	}
	if !report.OK || report.Unrepairable != 0 {
		t.Fatalf("expected clean repair, got %+v", report)
	}

	wantSomewhere := filepath.Join(currentLink, plat, "somewhere")
	if got, err := os.Readlink(filepath.Join(binDir, "somewhere")); err != nil || got != wantSomewhere {
		t.Fatalf("somewhere link = %q (err=%v), want %q", got, err, wantSomewhere)
	}
	wantSwd := filepath.Join(currentLink, plat, "swd")
	if got, err := os.Readlink(filepath.Join(binDir, "swd")); err != nil || got != wantSwd {
		t.Fatalf("swd link = %q (err=%v), want %q", got, err, wantSwd)
	}
	// External sw must remain a regular file untouched.
	swInfo, err := os.Lstat(extSW)
	if err != nil || swInfo.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("external sw was modified or replaced: info=%v err=%v", swInfo, err)
	}
	swBytes, _ := os.ReadFile(extSW)
	if !strings.Contains(string(swBytes), "external-sw") {
		t.Fatalf("external sw contents changed: %q", string(swBytes))
	}

	// Verify component receipts were created with matching SHA-256.
	for _, comp := range []string{"somewhere", "swd"} {
		raw, err := os.ReadFile(filepath.Join(updater.ComponentReceiptsDir(setup.home), comp+".json"))
		if err != nil {
			t.Fatalf("missing repaired receipt for %s: %v", comp, err)
		}
		var rec updater.ComponentReceipt
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatalf("invalid receipt JSON for %s: %v", comp, err)
		}
		wantHex, _ := sha256File(filepath.Join(platformDir, comp))
		if rec.BinarySHA256 != "sha256:"+wantHex {
			t.Fatalf("receipt %s sha256 = %q, want sha256:%s", comp, rec.BinarySHA256, wantHex)
		}
	}
}

func TestDaemonRepairLinuxUnitsAndLaunchdPlist(t *testing.T) {
	t.Run("linux missing and drifted units", func(t *testing.T) {
		setup, keyed := newTestRepairHome(t, "linux")
		setupManagedRelease(t, setup.home, "linux", "v1.0.0-abc123456789")
		if err := os.MkdirAll(setup.unitDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		// Write drifted swd.socket; leave swd.service missing.
		if err := os.WriteFile(filepath.Join(setup.unitDir(), daemonSocketUnit), []byte("[Unit]\nDescription=drifted\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		report, err := setup.repair(context.Background(), daemonRepairOptions{})
		if err != nil {
			t.Fatalf("repair failed: %v", err)
		}
		if report.Repaired < 3 {
			t.Fatalf("expected units and links repaired, got %+v", report)
		}
		expected := expectedSystemdUnits(setup)
		for _, unit := range []string{daemonSocketUnit, daemonServiceUnit} {
			got, err := os.ReadFile(filepath.Join(setup.unitDir(), unit))
			if err != nil || string(got) != expected[unit] {
				t.Fatalf("unit %s not reconciled: err=%v got=%q", unit, err, string(got))
			}
		}
		var sawReload, sawEnable bool
		for _, cmd := range keyed.Snapshot() {
			s := cmd.Name + " " + strings.Join(cmd.Args, " ")
			if s == "systemctl --user daemon-reload" {
				sawReload = true
			}
			if s == "systemctl --user enable --now swd.socket" {
				sawEnable = true
			}
		}
		if !sawReload || !sawEnable {
			t.Fatalf("expected daemon-reload and enable --now swd.socket, got %+v", keyed.Snapshot())
		}
	})

	t.Run("darwin missing and drifted plist", func(t *testing.T) {
		setup, keyed := newTestRepairHome(t, "darwin")
		setupManagedRelease(t, setup.home, "darwin", "v1.0.0-abc123456789")
		la := launchdAgent{setup}
		if err := os.MkdirAll(filepath.Dir(la.plistPath()), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(la.plistPath(), []byte("<plist><dict/></plist>"), 0o600); err != nil {
			t.Fatal(err)
		}

		report, err := setup.repair(context.Background(), daemonRepairOptions{})
		if err != nil {
			t.Fatalf("darwin repair failed: %v", err)
		}
		wantPlist, err := la.plist()
		if err != nil {
			t.Fatal(err)
		}
		gotPlist, err := os.ReadFile(la.plistPath())
		if err != nil || string(gotPlist) != string(wantPlist) {
			t.Fatalf("launchd plist not reconciled: err=%v", err)
		}
		var sawBootstrap bool
		for _, cmd := range keyed.Snapshot() {
			if cmd.Name == "launchctl" && len(cmd.Args) >= 2 && cmd.Args[0] == "bootstrap" {
				sawBootstrap = true
			}
		}
		if !sawBootstrap {
			t.Fatalf("expected launchctl bootstrap call, got %+v (report=%+v)", keyed.Snapshot(), report)
		}
	})
}

func TestDaemonRepairBundlesAndLock(t *testing.T) {
	setup, _ := newTestRepairHome(t, "linux")
	setupManagedRelease(t, setup.home, "linux", "v1.0.0-abc123456789")

	bundlesDir := filepath.Join(setup.stateDir(), "bundles")
	// 1. Recoverable bundle in exact production layout:
	//    - .current is a disallowed symlink (or corrupt pointer)
	//    - .previous is a real directory holding the valid previous generation payload.
	recDir := filepath.Join(bundlesDir, "demo-recover")
	prevDir := filepath.Join(recDir, ".previous")
	md, sd, execSHA, gen := makeBundleGen(t, prevDir, "demo-recover", "1.0.0", "demo-bin", "#!/bin/sh\necho ok\n", 0o755)
	wantHex := strings.TrimPrefix(gen, "sha256:")
	if err := os.Symlink("missing-gen", filepath.Join(recDir, ".current")); err != nil {
		t.Fatal(err)
	}

	// 2. Healthy bundle in exact production layout: regular .current file containing <64-hex>.
	healthyDir := filepath.Join(bundlesDir, "demo-healthy")
	hMD, hSD, hExecSHA, hGen := makeBundleGen(t, filepath.Join(healthyDir, "tmp-h"), "demo-healthy", "1.2.0", "healthy-bin", "#!/bin/sh\necho healthy\n", 0o755)
	hHex := strings.TrimPrefix(hGen, "sha256:")
	if err := os.Rename(filepath.Join(healthyDir, "tmp-h"), filepath.Join(healthyDir, hHex)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(healthyDir, ".current"), []byte(hHex), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := resolveActiveBundleDirChecked(healthyDir); err != nil || !ok {
		t.Fatalf("healthy fixture failed production resolution: ok=%t err=%v", ok, err)
	}

	// 3. Configure an active context with its own bundles.lock path.
	cfgDir := filepath.Join(setup.home, ".config", "somewhere")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctxLockPath := filepath.Join(setup.home, "ctx-pack", config.BundlesLockFilename)
	if err := os.MkdirAll(filepath.Dir(ctxLockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgTOML := "default_context = \"work\"\n\n[contexts.work]\nbundles_lock = \"" + ctxLockPath + "\"\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Write real ~/.config/somewhere/bundles.lock AND context bundles.lock containing:
	//    - demo-recover (stale v2 -> synced to restored v1)
	//    - demo-healthy (already valid -> synced if drifted)
	//    - ghost-bundle (absent from bundles/ -> removed)
	makeLock := func() config.BundlesLock {
		lock := config.NewBundlesLock()
		lock.Bundles["demo-recover"] = config.LockedBundle{
			Version:          "2.0.0",
			Platform:         setup.platform(),
			Trust:            "trusted",
			BundleGeneration: "sha256:" + strings.Repeat("a", 64),
			ManifestDigest:   "sha256:" + strings.Repeat("b", 64),
			SchemasDigest:    "sha256:" + strings.Repeat("c", 64),
			ExecutableSHA256: strings.Repeat("d", 64),
		}
		lock.Bundles["demo-healthy"] = config.LockedBundle{
			Version:          "1.2.0",
			Platform:         setup.platform(),
			Trust:            "trusted",
			BundleGeneration: hGen,
			ManifestDigest:   hMD,
			SchemasDigest:    hSD,
			ExecutableSHA256: hExecSHA,
		}
		lock.Bundles["ghost-bundle"] = config.LockedBundle{
			Version:          "0.1.0",
			Platform:         setup.platform(),
			Trust:            "trusted",
			BundleGeneration: "sha256:" + strings.Repeat("1", 64),
			ManifestDigest:   "sha256:" + strings.Repeat("2", 64),
			SchemasDigest:    "sha256:" + strings.Repeat("3", 64),
			ExecutableSHA256: strings.Repeat("4", 64),
		}
		return lock
	}
	lockPath := filepath.Join(cfgDir, config.BundlesLockFilename)
	if err := config.WriteBundlesLock(lockPath, makeLock()); err != nil {
		t.Fatal(err)
	}
	if err := config.WriteBundlesLock(ctxLockPath, makeLock()); err != nil {
		t.Fatal(err)
	}

	report, err := setup.repair(context.Background(), daemonRepairOptions{})
	if err != nil {
		t.Fatalf("expected recoverable repair to succeed, got %v (report=%+v)", err, report)
	}

	// Verify restored .current is a REGULAR file (NEVER a symlink) and passes production resolution.
	curPath := filepath.Join(recDir, ".current")
	curInfo, err := os.Lstat(curPath)
	if err != nil {
		t.Fatalf("stat restored .current: %v", err)
	}
	if curInfo.Mode()&os.ModeSymlink != 0 || !curInfo.Mode().IsRegular() {
		t.Fatalf("restored .current must be a regular file, got mode=%v", curInfo.Mode())
	}
	curBytes, err := os.ReadFile(curPath)
	if err != nil || strings.TrimSpace(string(curBytes)) != wantHex {
		t.Fatalf("restored .current = %q (err=%v), want %q", string(curBytes), err, wantHex)
	}
	resolvedDir, ok, err := resolveActiveBundleDirChecked(recDir)
	if err != nil || !ok {
		t.Fatalf("restored bundle failed resolveActiveBundleDirChecked: ok=%t err=%v", ok, err)
	}
	if filepath.Base(resolvedDir) != wantHex {
		t.Fatalf("resolved dir = %s, want base %s", resolvedDir, wantHex)
	}

	var sawRestored bool
	for _, a := range report.Actions {
		if a.Component == "bundle.demo-recover" && a.Status == repairStatusRestoredPrevious && a.Action == "restored_previous" {
			sawRestored = true
		}
	}
	if !sawRestored {
		t.Fatalf("expected restored_previous action in report: %+v", report.Actions)
	}

	// Verify BOTH global and context-scoped bundles.lock files were reconciled cleanly.
	for _, lp := range []string{lockPath, ctxLockPath} {
		repairedLock, err := config.ReadBundlesLock(lp)
		if err != nil {
			t.Fatalf("failed reading repaired lock %s: %v", lp, err)
		}
		if _, exists := repairedLock.Bundles["ghost-bundle"]; exists {
			t.Fatalf("stale ghost-bundle entry was not removed from %s: %+v", lp, repairedLock.Bundles)
		}
		gotEntry, exists := repairedLock.Bundles["demo-recover"]
		if !exists || gotEntry.Version != "1.0.0" || gotEntry.BundleGeneration != gen || gotEntry.ManifestDigest != md || gotEntry.SchemasDigest != sd || gotEntry.ExecutableSHA256 != execSHA {
			t.Fatalf("demo-recover lock entry not synced in %s: %+v (want ver=1.0.0 gen=%s)", lp, gotEntry, gen)
		}
		if _, exists := repairedLock.Bundles["demo-healthy"]; !exists {
			t.Fatalf("demo-healthy entry missing from %s", lp)
		}
	}

	// 5. Unrepairable bundle: .current corrupt and no valid .previous -> fails closed AND
	//    NEVER deletes its entry from bundles.lock!
	corruptDir := filepath.Join(bundlesDir, "corrupt-bundle")
	if err := os.MkdirAll(corruptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", filepath.Join(corruptDir, ".current")); err != nil {
		t.Fatal(err)
	}
	lockWithCorrupt, err := config.ReadBundlesLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	corruptEntry := config.LockedBundle{
		Version:          "9.9.9",
		Platform:         setup.platform(),
		Trust:            "trusted",
		BundleGeneration: "sha256:" + strings.Repeat("5", 64),
		ManifestDigest:   "sha256:" + strings.Repeat("6", 64),
		SchemasDigest:    "sha256:" + strings.Repeat("7", 64),
		ExecutableSHA256: strings.Repeat("8", 64),
	}
	lockWithCorrupt.Bundles["corrupt-bundle"] = corruptEntry
	lockWithCorrupt.Bundles["absent-ghost"] = corruptEntry
	if err := config.WriteBundlesLock(lockPath, lockWithCorrupt); err != nil {
		t.Fatal(err)
	}

	failReport, failErr := setup.repair(context.Background(), daemonRepairOptions{})
	if failErr == nil {
		t.Fatalf("expected error for corrupt bundle with no .previous, got report=%+v", failReport)
	}
	if failReport.OK || failReport.Unrepairable == 0 {
		t.Fatalf("expected unrepairable finding, got %+v", failReport)
	}
	afterFailLock, err := config.ReadBundlesLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, exists := afterFailLock.Bundles["corrupt-bundle"]; !exists || got != corruptEntry {
		t.Fatalf("failed-inspection bundle corrupt-bundle MUST stay intact in bundles.lock: exists=%t got=%+v want=%+v", exists, got, corruptEntry)
	}
	if _, exists := afterFailLock.Bundles["absent-ghost"]; exists {
		t.Fatalf("truly absent bundle absent-ghost should have been removed from bundles.lock")
	}
}

func TestDaemonRepairDryRunMakesZeroMutations(t *testing.T) {
	setup, keyed := newTestRepairHome(t, "linux")
	setupManagedRelease(t, setup.home, "linux", "v1.0.0-abc123456789")
	binDir := filepath.Join(setup.home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Broken bundle with valid production .previous directory.
	recDir := filepath.Join(setup.stateDir(), "bundles", "dry-bundle")
	makeBundleGen(t, filepath.Join(recDir, ".previous"), "dry-bundle", "1.0.0", "dry-bin", "#!/bin/sh\necho ok\n", 0o755)
	if err := os.Symlink("broken", filepath.Join(recDir, ".current")); err != nil {
		t.Fatal(err)
	}

	report, err := setup.repair(context.Background(), daemonRepairOptions{dryRun: true})
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if !report.DryRun || report.Repaired != 0 || report.Planned == 0 {
		t.Fatalf("expected dry-run planned actions with zero repaired, got %+v", report)
	}
	// Symlinks must still be absent.
	if _, err := os.Lstat(filepath.Join(binDir, "somewhere")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run created somewhere symlink: %v", err)
	}
	// Units must still be absent.
	if _, err := os.Lstat(filepath.Join(setup.unitDir(), daemonSocketUnit)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run created swd.socket: %v", err)
	}
	// Bundle .current must still point to "broken".
	if target, err := os.Readlink(filepath.Join(recDir, ".current")); err != nil || target != "broken" {
		t.Fatalf("dry-run mutated bundle .current: target=%q err=%v", target, err)
	}
	// Receipts must still be absent.
	if _, err := os.Lstat(updater.ComponentReceiptsDir(setup.home)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run created component receipts dir: %v", err)
	}
	// No mutating systemctl commands should have been called (read-only is-active/is-enabled are fine).
	for _, cmd := range keyed.Snapshot() {
		for _, arg := range cmd.Args {
			if arg == "daemon-reload" || arg == "enable" || arg == "disable" || arg == "restart" || arg == "stop" {
				t.Fatalf("dry-run invoked mutating command: %s %s", cmd.Name, strings.Join(cmd.Args, " "))
			}
		}
	}
}

func TestDaemonRepairArtifactCacheUnits(t *testing.T) {
	t.Run("linux drifted unit dry-run and live repair", func(t *testing.T) {
		setup, keyed := newTestRepairHome(t, "linux")
		setupManagedRelease(t, setup.home, "linux", "v1.0.0-abc123456789")
		if err := os.MkdirAll(setup.unitDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		rootDir := filepath.Join(setup.home, ".local", "share", "somewhere", "artifacts")
		driftedUnit := `[Unit]
Description=Old unit

[Service]
ExecStart=/old/path/swd --address 172.16.0.1 --port 9419 --root ` + rootDir + `
`
		cachePath := filepath.Join(setup.unitDir(), artifactCacheUnit)
		if err := os.WriteFile(cachePath, []byte(driftedUnit), 0o600); err != nil {
			t.Fatal(err)
		}
		keyed.Replies["systemctl --user is-active "+artifactCacheUnit] = runner.KeyedReply{
			Result: runner.Result{Stdout: []byte("inactive\n"), ExitCode: 3},
			Err:    errors.New("exit status 3"),
		}
		keyed.Replies["systemctl --user is-enabled "+artifactCacheUnit] = runner.KeyedReply{
			Result: runner.Result{Stdout: []byte("disabled\n"), ExitCode: 1},
			Err:    errors.New("exit status 1"),
		}
		keyed.Replies["systemctl --user enable --now "+artifactCacheUnit] = runner.Stdout("")

		// Dry-run must report planned repair without mutating unit file or running mutators.
		dryReport, err := setup.repair(context.Background(), daemonRepairOptions{dryRun: true})
		if err != nil {
			t.Fatalf("dry-run failed: %v (report=%+v)", err, dryReport)
		}
		gotAfterDry, _ := os.ReadFile(cachePath)
		if string(gotAfterDry) != driftedUnit {
			t.Fatalf("dry-run mutated artifact cache unit: %q", string(gotAfterDry))
		}
		sawPlanned := false
		for _, a := range dryReport.Actions {
			if a.Component == "unit."+artifactCacheUnit && a.Status == repairStatusPlanned {
				sawPlanned = true
			}
		}
		if !sawPlanned {
			t.Fatalf("expected planned repair for %s in dry-run: %+v", artifactCacheUnit, dryReport.Actions)
		}

		// Live repair rewrites canonical unit, runs daemon-reload and enable --now.
		liveReport, err := setup.repair(context.Background(), daemonRepairOptions{})
		if err != nil {
			t.Fatalf("live repair failed: %v (report=%+v)", err, liveReport)
		}
		wantUnit := renderArtifactCacheSystemdUnit(setup.link(), netip.MustParseAddr("172.16.0.1"), 9419, rootDir)
		gotAfterLive, err := os.ReadFile(cachePath)
		if err != nil || string(gotAfterLive) != wantUnit {
			t.Fatalf("artifact cache unit not repaired:\ngot=%q\nwant=%q\nerr=%v", string(gotAfterLive), wantUnit, err)
		}
		sawEnable := false
		for _, cmd := range keyed.Snapshot() {
			if cmd.Name == "systemctl" && strings.Join(cmd.Args, " ") == "--user enable --now "+artifactCacheUnit {
				sawEnable = true
			}
		}
		if !sawEnable {
			t.Fatalf("expected enable --now %s call, got %+v", artifactCacheUnit, keyed.Snapshot())
		}
	})

	t.Run("linux corrupted unparseable unit fails closed", func(t *testing.T) {
		setup, _ := newTestRepairHome(t, "linux")
		setupManagedRelease(t, setup.home, "linux", "v1.0.0-abc123456789")
		if err := os.MkdirAll(setup.unitDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(setup.unitDir(), artifactCacheUnit), []byte("garbage not a unit\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		report, err := setup.repair(context.Background(), daemonRepairOptions{})
		if err == nil || report.OK || report.Unrepairable == 0 {
			t.Fatalf("expected unrepairable error for corrupted artifact cache unit, got err=%v report=%+v", err, report)
		}
	})

	t.Run("darwin drifted plist dry-run and live repair", func(t *testing.T) {
		setup, keyed := newTestRepairHome(t, "darwin")
		setupManagedRelease(t, setup.home, "darwin", "v1.0.0-abc123456789")
		agentsDir := filepath.Join(setup.home, "Library", "LaunchAgents")
		if err := os.MkdirAll(agentsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		plistPath := filepath.Join(agentsDir, artifactCacheLaunchdLabel+".plist")
		driftedPlist := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>wrong.label</string>
	<key>ProgramArguments</key>
	<array>
		<string>/old/path/swd</string>
		<string>--address</string>
		<string>172.16.0.1</string>
		<string>--root</string>
		<string>/tmp/artifacts</string>
	</array>
</dict>
</plist>
`
		if err := os.WriteFile(plistPath, []byte(driftedPlist), 0o600); err != nil {
			t.Fatal(err)
		}
		service := "gui/501/" + artifactCacheLaunchdLabel
		keyed.Replies["launchctl print "+service] = runner.Stdout("gui/501/" + artifactCacheLaunchdLabel + " = {\n\tstate = not running\n}\n")
		keyed.Replies["launchctl bootout "+service] = runner.Stdout("")
		keyed.Replies["launchctl bootstrap gui/501 "+plistPath] = runner.Stdout("")

		// Dry-run reports planned repair without touching plist or calling bootout/bootstrap.
		dryReport, err := setup.repair(context.Background(), daemonRepairOptions{dryRun: true})
		if err != nil {
			t.Fatalf("dry-run failed: %v (report=%+v)", err, dryReport)
		}
		gotAfterDry, _ := os.ReadFile(plistPath)
		if string(gotAfterDry) != driftedPlist {
			t.Fatalf("dry-run mutated artifact cache plist")
		}
		sawPlanned := false
		for _, a := range dryReport.Actions {
			if a.Component == "agent."+artifactCacheLaunchdLabel && a.Status == repairStatusPlanned {
				sawPlanned = true
			}
		}
		if !sawPlanned {
			t.Fatalf("expected planned repair for %s: %+v", artifactCacheLaunchdLabel, dryReport.Actions)
		}

		// Live repair fixes Label, ProgramArguments[0], adds --serve-artifacts, and reloads via bootout+bootstrap.
		liveReport, err := setup.repair(context.Background(), daemonRepairOptions{})
		if err != nil {
			t.Fatalf("live repair failed: %v (report=%+v)", err, liveReport)
		}
		gotBytes, err := os.ReadFile(plistPath)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseArtifactCachePlist(gotBytes)
		if err != nil {
			t.Fatalf("repaired plist invalid XML: %v\n%s", err, string(gotBytes))
		}
		if parsed.label != artifactCacheLaunchdLabel {
			t.Fatalf("repaired label = %q, want %q", parsed.label, artifactCacheLaunchdLabel)
		}
		if len(parsed.programArguments) == 0 || parsed.programArguments[0] != setup.link() {
			t.Fatalf("repaired ProgramArguments[0] = %v, want %q", parsed.programArguments, setup.link())
		}
		if !hasServeArtifactsFlag(parsed.programArguments) {
			t.Fatalf("repaired ProgramArguments missing --serve-artifacts: %v", parsed.programArguments)
		}
		var sawBootout, sawBootstrap bool
		for _, cmd := range keyed.Snapshot() {
			if cmd.Name == "launchctl" && len(cmd.Args) == 2 && cmd.Args[0] == "bootout" && cmd.Args[1] == service {
				sawBootout = true
			}
			if cmd.Name == "launchctl" && len(cmd.Args) == 3 && cmd.Args[0] == "bootstrap" && cmd.Args[2] == plistPath {
				sawBootstrap = true
			}
		}
		if !sawBootout || !sawBootstrap {
			t.Fatalf("expected bootout and bootstrap for %s, got %+v", service, keyed.Snapshot())
		}
	})

	t.Run("darwin malformed plist fails closed", func(t *testing.T) {
		setup, _ := newTestRepairHome(t, "darwin")
		setupManagedRelease(t, setup.home, "darwin", "v1.0.0-abc123456789")
		agentsDir := filepath.Join(setup.home, "Library", "LaunchAgents")
		if err := os.MkdirAll(agentsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(agentsDir, artifactCacheLaunchdLabel+".plist"), []byte("<not valid xml"), 0o600); err != nil {
			t.Fatal(err)
		}
		report, err := setup.repair(context.Background(), daemonRepairOptions{})
		if err == nil || report.OK || report.Unrepairable == 0 {
			t.Fatalf("expected unrepairable error for malformed plist, got err=%v report=%+v", err, report)
		}
	})

	t.Run("linux drifted active disabled unit restarts after enable", func(t *testing.T) {
		setup, keyed := newTestRepairHome(t, "linux")
		setupManagedRelease(t, setup.home, "linux", "v1.0.0-abc123456789")
		if err := os.MkdirAll(setup.unitDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		rootDir := filepath.Join(setup.home, ".local", "share", "somewhere", "artifacts")
		driftedUnit := `[Unit]
Description=Old unit

[Service]
ExecStart=/old/path/swd --address 172.16.0.1 --port 9419 --root ` + rootDir + `
`
		cachePath := filepath.Join(setup.unitDir(), artifactCacheUnit)
		if err := os.WriteFile(cachePath, []byte(driftedUnit), 0o600); err != nil {
			t.Fatal(err)
		}
		keyed.Replies["systemctl --user is-active "+artifactCacheUnit] = runner.Stdout("active\n")
		keyed.Replies["systemctl --user is-enabled "+artifactCacheUnit] = runner.KeyedReply{
			Result: runner.Result{Stdout: []byte("disabled\n"), ExitCode: 1},
			Err:    errors.New("exit status 1"),
		}
		keyed.Replies["systemctl --user enable "+artifactCacheUnit] = runner.Stdout("")
		keyed.Replies["systemctl --user restart "+artifactCacheUnit] = runner.Stdout("")

		report, err := setup.repair(context.Background(), daemonRepairOptions{})
		if err != nil {
			t.Fatalf("live repair failed: %v (report=%+v)", err, report)
		}
		reloadIdx, enableIdx, restartIdx := -1, -1, -1
		for i, cmd := range keyed.Snapshot() {
			if cmd.Name != "systemctl" {
				continue
			}
			line := strings.Join(cmd.Args, " ")
			switch line {
			case "--user daemon-reload":
				reloadIdx = i
			case "--user enable " + artifactCacheUnit:
				enableIdx = i
			case "--user restart " + artifactCacheUnit:
				restartIdx = i
			}
		}
		if reloadIdx < 0 || enableIdx < 0 || restartIdx < 0 {
			t.Fatalf("expected daemon-reload, enable, and restart for %s; got reload=%d enable=%d restart=%d cmds=%+v",
				artifactCacheUnit, reloadIdx, enableIdx, restartIdx, keyed.Snapshot())
		}
		if reloadIdx >= restartIdx {
			t.Fatalf("expected daemon-reload before restart; got reload=%d restart=%d", reloadIdx, restartIdx)
		}
	})
}

func TestDaemonRepairInstallJSONValidation(t *testing.T) {
	setupActiveBundle := func(t *testing.T, bundleID string) (daemonSetup, string, string, string) {
		t.Helper()
		setup, _ := newTestRepairHome(t, "linux")
		setupManagedRelease(t, setup.home, "linux", "v1.0.0-abc123456789")
		bundleDir := filepath.Join(setup.stateDir(), "bundles", bundleID)
		tmpDir := filepath.Join(bundleDir, "tmp")
		_, _, execSHA, gen := makeBundleGen(t, tmpDir, bundleID, "1.0.0", "demo-bin", "#!/bin/sh\necho ok\n", 0o755)
		genHex := strings.TrimPrefix(gen, "sha256:")
		genDir := filepath.Join(bundleDir, genHex)
		if err := os.Rename(tmpDir, genDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bundleDir, ".current"), []byte(genHex), 0o600); err != nil {
			t.Fatal(err)
		}
		return setup, bundleDir, genDir, execSHA
	}

	t.Run("missing install.json fails closed without previous", func(t *testing.T) {
		setup, _, genDir, _ := setupActiveBundle(t, "no-install")
		if err := os.Remove(filepath.Join(genDir, "install.json")); err != nil {
			t.Fatal(err)
		}
		report, err := setup.repair(context.Background(), daemonRepairOptions{})
		if err == nil || report.OK || report.Unrepairable == 0 {
			t.Fatalf("expected unrepairable for missing install.json, got err=%v report=%+v", err, report)
		}
	})

	t.Run("missing install.json triggers previous restore", func(t *testing.T) {
		setup, bundleDir, genDir, _ := setupActiveBundle(t, "restore-on-bad-install")
		if err := os.Remove(filepath.Join(genDir, "install.json")); err != nil {
			t.Fatal(err)
		}
		_, _, _, prevGen := makeBundleGen(t, filepath.Join(bundleDir, ".previous"), "restore-on-bad-install", "0.9.0", "demo-bin", "#!/bin/sh\necho prev\n", 0o755)
		prevHex := strings.TrimPrefix(prevGen, "sha256:")

		report, err := setup.repair(context.Background(), daemonRepairOptions{})
		if err != nil {
			t.Fatalf("expected restore from .previous to succeed, got err=%v report=%+v", err, report)
		}
		cur, err := os.ReadFile(filepath.Join(bundleDir, ".current"))
		if err != nil || strings.TrimSpace(string(cur)) != prevHex {
			t.Fatalf(".current = %q (err=%v), want %q", string(cur), err, prevHex)
		}
	})

	cases := []struct {
		name string
		body func(execSHA string) []byte
	}{
		{"malformed json", func(string) []byte { return []byte("{not json") }},
		{"null json", func(string) []byte { return []byte("null") }},
		{"missing trust", func(sha string) []byte {
			b, _ := json.Marshal(map[string]any{"executable": "demo-bin", "executable_sha256": sha})
			return b
		}},
		{"invalid trust", func(sha string) []byte {
			b, _ := json.Marshal(map[string]any{"executable": "demo-bin", "executable_sha256": sha, "trust": "bogus"})
			return b
		}},
		{"unknown field", func(sha string) []byte {
			b, _ := json.Marshal(map[string]any{"executable": "demo-bin", "executable_sha256": sha, "trust": "trusted", "extra": true})
			return b
		}},
		{"trailing data", func(sha string) []byte {
			b, _ := json.Marshal(map[string]any{"executable": "demo-bin", "executable_sha256": sha, "trust": "trusted"})
			return append(b, []byte("{}")...)
		}},
		{"sha256 mismatch", func(string) []byte {
			b, _ := json.Marshal(map[string]any{"executable": "demo-bin", "executable_sha256": strings.Repeat("0", 64), "trust": "trusted"})
			return b
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setup, _, genDir, execSHA := setupActiveBundle(t, "bad-install")
			if err := os.WriteFile(filepath.Join(genDir, "install.json"), tc.body(execSHA), 0o600); err != nil {
				t.Fatal(err)
			}
			report, err := setup.repair(context.Background(), daemonRepairOptions{})
			if err == nil || report.OK || report.Unrepairable == 0 {
				t.Fatalf("case %s: expected unrepairable, got err=%v report=%+v", tc.name, err, report)
			}
		})
	}

	t.Run("symlink install.json fails closed", func(t *testing.T) {
		setup, _, genDir, _ := setupActiveBundle(t, "symlink-install")
		outside := filepath.Join(setup.home, "outside-install.json")
		orig, err := os.ReadFile(filepath.Join(genDir, "install.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outside, orig, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(genDir, "install.json")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(genDir, "install.json")); err != nil {
			t.Fatal(err)
		}
		report, err := setup.repair(context.Background(), daemonRepairOptions{})
		if err == nil || report.OK || report.Unrepairable == 0 {
			t.Fatalf("expected unrepairable for symlink install.json, got err=%v report=%+v", err, report)
		}
	})

	t.Run("previous missing trust prevents restore", func(t *testing.T) {
		setup, bundleDir, genDir, _ := setupActiveBundle(t, "prev-no-trust")
		if err := os.Remove(filepath.Join(genDir, "install.json")); err != nil {
			t.Fatal(err)
		}
		_, _, prevSHA, _ := makeBundleGen(t, filepath.Join(bundleDir, ".previous"), "prev-no-trust", "0.9.0", "demo-bin", "#!/bin/sh\necho prev\n", 0o755)
		badPrev, _ := json.Marshal(map[string]any{"executable": "demo-bin", "executable_sha256": prevSHA})
		if err := os.WriteFile(filepath.Join(bundleDir, ".previous", "install.json"), badPrev, 0o600); err != nil {
			t.Fatal(err)
		}
		report, err := setup.repair(context.Background(), daemonRepairOptions{})
		if err == nil || report.OK || report.Unrepairable == 0 {
			t.Fatalf("expected unrepairable when .previous lacks trust, got err=%v report=%+v", err, report)
		}
	})
}

func TestDaemonRepairExplicitContext(t *testing.T) {
	setup, _ := newTestRepairHome(t, runtime.GOOS)
	setupManagedRelease(t, setup.home, runtime.GOOS, "v1.0.0-abc123456789")

	cfgDir := filepath.Join(setup.home, ".config", "somewhere")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	workLockPath := filepath.Join(setup.home, "ctx-work", config.BundlesLockFilename)
	altLockPath := filepath.Join(setup.home, "ctx-alt", config.BundlesLockFilename)
	for _, lp := range []string{workLockPath, altLockPath} {
		if err := os.MkdirAll(filepath.Dir(lp), 0o700); err != nil {
			t.Fatal(err)
		}
		lock := config.NewBundlesLock()
		lock.Bundles["ghost-bundle"] = config.LockedBundle{
			Version:          "0.1.0",
			Platform:         setup.platform(),
			Trust:            "trusted",
			BundleGeneration: "sha256:" + strings.Repeat("1", 64),
			ManifestDigest:   "sha256:" + strings.Repeat("2", 64),
			SchemasDigest:    "sha256:" + strings.Repeat("3", 64),
			ExecutableSHA256: strings.Repeat("4", 64),
		}
		if err := config.WriteBundlesLock(lp, lock); err != nil {
			t.Fatal(err)
		}
	}
	cfgTOML := "default_context = \"work\"\n\n" +
		"[contexts.work]\nbundles_lock = \"" + workLockPath + "\"\n\n" +
		"[contexts.alt]\nbundles_lock = \"" + altLockPath + "\"\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify Cobra CLI --context alt overrides SOMEWHERE_CONTEXT=work.
	t.Setenv("HOME", setup.home)
	t.Setenv("SOMEWHERE_CONTEXT", "work")
	var out, errOut bytes.Buffer
	root := NewRootCommand(Dependencies{Out: &out, ErrOut: &errOut})
	root.SetArgs([]string{"--context", "alt", "-o", "json", "admin", "daemon", "repair", "--dry-run"})
	_ = root.Execute()

	var cliReport DaemonRepairReport
	if err := json.Unmarshal(out.Bytes(), &cliReport); err != nil {
		t.Fatalf("failed decoding repair JSON output %q (stderr=%q): %v", out.String(), errOut.String(), err)
	}
	sawAlt, sawWork := false, false
	for _, a := range cliReport.Actions {
		if a.Component == "bundles.lock.alt" {
			sawAlt = true
		}
		if a.Component == "bundles.lock.work" {
			sawWork = true
		}
	}
	if !sawAlt || sawWork {
		t.Fatalf("expected --context alt to target bundles.lock.alt (not work); sawAlt=%t sawWork=%t actions=%+v", sawAlt, sawWork, cliReport.Actions)
	}

	// Verify live repair with explicit contextName reconciles alt's lock and leaves work's untouched.
	if _, err := setup.repair(context.Background(), daemonRepairOptions{contextName: "alt"}); err != nil {
		t.Fatalf("repair for alt context failed: %v", err)
	}
	altLock, err := config.ReadBundlesLock(altLockPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := altLock.Bundles["ghost-bundle"]; exists {
		t.Fatalf("expected ghost-bundle removed from alt bundles.lock, got %+v", altLock.Bundles)
	}
	workLock, err := config.ReadBundlesLock(workLockPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := workLock.Bundles["ghost-bundle"]; !exists {
		t.Fatalf("expected work bundles.lock to remain untouched, got %+v", workLock.Bundles)
	}
}

func TestDaemonRepairSomewhereReceiptTracksSwWithoutServiceUnit(t *testing.T) {
	t.Parallel()
	setup, _ := newTestRepairHome(t, "linux")
	platDir := filepath.Join(updater.InstallRoot(setup.home), "releases", "dev-20261227-abc12345", setup.platform())
	if err := os.MkdirAll(platDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(platDir, "somewhere"), []byte("somewhere-binary-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(platDir, "sw"), []byte("sw-binary-bytes-different"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(platDir, "swd"), []byte("swd-binary-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	relDir := filepath.Dir(platDir)
	currentLink := filepath.Join(updater.InstallRoot(setup.home), "current")
	if err := os.Symlink(relDir, currentLink); err != nil {
		t.Fatal(err)
	}
	swSHA, err := sha256File(filepath.Join(platDir, "sw"))
	if err != nil {
		t.Fatal(err)
	}
	swLinkTarget := filepath.Join(currentLink, setup.platform(), "sw")

	// Plant a legacy somewhere.json that wrongly recorded service_unit = swd.service.
	if err := updater.WriteComponentReceipt(setup.home, updater.ComponentReceipt{
		SchemaVersion: componentReceiptSchemaVersion,
		Component:     "somewhere",
		Version:       "dev-20261227-abc12345",
		Commit:        "abc12345",
		Channel:       "local",
		DevOverride:   true,
		InstalledPath: swLinkTarget,
		BinarySHA256:  "sha256:" + swSHA,
		ServiceUnit:   daemonServiceUnit,
		InstalledAt:   "2026-12-27T18:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}

	// Repair must clear service_unit on somewhere.json while preserving sw target and setting swd.service on swd.json.
	if _, err := setup.repair(context.Background(), daemonRepairOptions{}); err != nil {
		t.Fatalf("repair failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(updater.ComponentReceiptsDir(setup.home), "somewhere.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got updater.ComponentReceipt
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.InstalledPath != swLinkTarget || got.BinarySHA256 != "sha256:"+swSHA || got.ServiceUnit != "" {
		t.Fatalf("unexpected repaired somewhere.json: %+v", got)
	}

	swdRaw, err := os.ReadFile(filepath.Join(updater.ComponentReceiptsDir(setup.home), "swd.json"))
	if err != nil {
		t.Fatal(err)
	}
	var swdGot updater.ComponentReceipt
	if err := json.Unmarshal(swdRaw, &swdGot); err != nil {
		t.Fatal(err)
	}
	if swdGot.ServiceUnit != daemonServiceUnit {
		t.Fatalf("expected swd.json service_unit=%q, got %+v", daemonServiceUnit, swdGot)
	}

	// A follow-up dry-run must report receipt.somewhere and receipt.swd both ok (zero planned).
	dry, err := setup.repair(context.Background(), daemonRepairOptions{dryRun: true})
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	for _, want := range []string{"receipt.somewhere", "receipt.swd"} {
		found := false
		for _, a := range dry.Actions {
			if a.Component == want {
				found = true
				if a.Status != repairStatusOK {
					t.Fatalf("expected %s ok on dry-run, got %+v", want, a)
				}
			}
		}
		if !found {
			t.Fatalf("missing %s in dry-run actions: %+v", want, dry.Actions)
		}
	}
}
