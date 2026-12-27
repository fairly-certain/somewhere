package updater

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type argRunner struct {
	mu         sync.Mutex
	checkStore runner.KeyedReply
	versionOut runner.KeyedReply
	hasVersion bool
}

func (r *argRunner) Run(_ context.Context, cmd runner.Command) (runner.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, arg := range cmd.Args {
		switch arg {
		case "--check-store":
			return r.checkStore.Result, r.checkStore.Err
		case "--version":
			if r.hasVersion {
				return r.versionOut.Result, r.versionOut.Err
			}
			return runner.Result{}, errors.New("no version stub")
		}
	}
	return runner.Result{}, nil
}

func (r *argRunner) Replace(runner.Command) error { return nil }

func (r *argRunner) setVersion(rep runner.KeyedReply) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.versionOut = rep
	r.hasVersion = true
}

type steppingClock struct {
	mu   sync.Mutex
	now  time.Time
	step time.Duration
}

func (c *steppingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *steppingClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	step := c.step
	if step <= 0 {
		step = d
	}
	c.now = c.now.Add(step)
	t := c.now
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- t
	return ch
}

func fullManifestSource(t *testing.T, ver string, signer testSigner) (*TrustRootsConfig, fixtureManifestSource) {
	t.Helper()
	roots := &TrustRootsConfig{
		SchemaVersion: 1,
		Namespace:     ReleaseNamespace,
		Signers: []TrustRootSigner{{
			KeyID: "test-1", Principal: signer.principal, Status: "active",
			ValidFrom: "2026-01-01T00:00:00Z", ValidUntil: "2028-01-01T00:00:00Z",
			AllowedSigner: signer.allowedSigner,
		}},
	}
	return roots, fixtureManifestSource{
		version:    ver,
		signer:     signer,
		includeAll: true,
	}
}

func TestPreflightDiskSpaceBlocksBeforeStaging(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	signer := newTestSigner(t, "release@example.com")
	roots, src := fullManifestSource(t, "v1.0.0", signer)
	mgr := fixtureManager(home, "v1.0.0")
	mgr.Source = src
	mgr.TrustRoots = roots
	mgr.Clock = fixedClock{now: time.Date(2026, 11, 25, 21, 0, 0, 0, time.UTC)}
	mgr.DiskAvailable = func(string) (uint64, error) { return 1024, nil }

	_, err := mgr.Install(context.Background(), "v1.0.0")
	if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_DISK_SPACE") {
		t.Fatalf("expected SW_UPDATE_DISK_SPACE, got %v", err)
	}
	if _, statErr := os.Lstat(releasesDir(mgr.installRoot())); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("disk preflight failure must not create releases dir: %v", statErr)
	}
}

func TestCheckStorePinnedBlocksCurrentFlipAndEmitsEvidence(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	signer := newTestSigner(t, "release@example.com")
	roots, src1 := fullManifestSource(t, "v1.0.0", signer)

	mgr := fixtureManager(home, "v1.0.0")
	mgr.HostOS = "linux"
	mgr.HostArch = "amd64"
	mgr.Source = src1
	mgr.TrustRoots = roots
	mgr.Clock = fixedClock{now: time.Date(2026, 11, 25, 21, 0, 0, 0, time.UTC)}
	mgr.DiskAvailable = func(string) (uint64, error) { return 1 << 30, nil }

	first, err := mgr.Install(context.Background(), "v1.0.0")
	if err != nil {
		t.Fatalf("initial install: %v", err)
	}
	// Create swd.db on disk so --check-store runs even without --apply-daemon.
	dbPath := mgr.storePath()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath, []byte("sqlite-forged-db-v1"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, src2 := fullManifestSource(t, "v1.1.0", signer)
	mgr.Source = src2
	mgr.Runner = &argRunner{
		checkStore: runner.KeyedReply{
			Result: runner.Result{
				Stderr:   []byte("forged: stale-generation (SW_GENERATION_PINNED): op_01abc pins workflow.v1"),
				ExitCode: 1,
			},
			Err: errors.New("exit status 1"),
		},
	}

	_, err = mgr.Install(context.Background(), "v1.1.0")
	if err == nil || !strings.Contains(err.Error(), "SW_DAEMON_BUILD_PINNED") {
		t.Fatalf("expected SW_DAEMON_BUILD_PINNED, got %v", err)
	}
	assertLink(t, currentLink(mgr.installRoot()), first.ReleaseDir)

	// Verify evidence packet was emitted.
	rawEvidence, readErr := os.ReadFile(UpgradeEvidencePath(home))
	if readErr != nil {
		t.Fatalf("read upgrade-evidence.jsonl: %v", readErr)
	}
	var pkt UpgradeEvidence
	if err := json.Unmarshal(bytesTrimLastLine(rawEvidence), &pkt); err != nil {
		t.Fatalf("decode evidence: %v\n%s", err, rawEvidence)
	}
	if pkt.Kind != EvidenceKindPinned || pkt.ReasonCode != "SW_DAEMON_BUILD_PINNED" || len(pkt.PinnedOperations) != 1 || pkt.PinnedOperations[0] != "op_01abc" {
		t.Fatalf("unexpected evidence packet: %+v", pkt)
	}
}

func TestFaultInjectionCrashingForgedAutoRollsBackWithZeroDBLoss(t *testing.T) {
	t.Parallel()
	runFaultInjectionRollback(t)
}

func TestConcurrentReadAndRollbackStress(t *testing.T) {
	t.Parallel()
	runFaultInjectionRollback(t)
}

func runFaultInjectionRollback(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	signer := newTestSigner(t, "release@example.com")
	roots, src1 := fullManifestSource(t, "v1.0.0", signer)

	clk := &steppingClock{now: time.Date(2026, 11, 25, 21, 0, 0, 0, time.UTC), step: 5 * time.Second}
	mgr := fixtureManager(home, "v1.0.0")
	mgr.HostOS = "linux"
	mgr.HostArch = "amd64"
	mgr.Source = src1
	mgr.TrustRoots = roots
	mgr.Clock = clk
	mgr.DiskAvailable = func(string) (uint64, error) { return 1 << 30, nil }

	var mu sync.Mutex
	activeBuild := "swd v0.9.0 000000"
	epoch := int64(10)
	daemonAlive := true
	shouldCrash := false
	giveWayCalled := false

	ar := &argRunner{
		checkStore: runner.Stdout(`{"readable":true,"opening":"existing"}`),
		versionOut: runner.Stdout(`{"product":"somewhere","command":"forged","version":"v1.0.0","commit":"abcdef"}`),
		hasVersion: true,
	}
	mgr.Runner = ar
	mgr.ReconcileSupervisor = func(context.Context, bool) (bool, error) { return false, nil }
	mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) {
		mu.Lock()
		defer mu.Unlock()
		if !daemonAlive {
			return nil, errors.New("connection refused: crashed new forged")
		}
		return &DaemonRunning{
			Daemon:  "dmn_host",
			Build:   activeBuild,
			Epoch:   epoch,
			Serving: epoch,
			API:     kernel.APIRange{Min: 8, Max: 8},
		}, nil
	}
	mgr.GiveWayDaemon = func(context.Context, string, string) error {
		mu.Lock()
		defer mu.Unlock()
		giveWayCalled = true
		if shouldCrash {
			// New forged starts and immediately crashes!
			daemonAlive = false
			return nil
		}
		epoch++
		activeBuild = "swd v1.0.0 abcdef"
		daemonAlive = true
		return nil
	}
	mgr.StopDaemon = func(context.Context) error { return nil }
	mgr.StartPreviousDaemon = func(context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		epoch++
		activeBuild = "swd v1.0.0 abcdef"
		daemonAlive = true
		return nil
	}

	first, err := mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.0.0", ApplyDaemon: true})
	if err != nil {
		t.Fatalf("install v1.0.0 with daemon: %v", err)
	}
	assertLink(t, currentLink(mgr.installRoot()), first.ReleaseDir)
	assertLink(t, mgr.binPath("swd"), filepath.Join(currentLink(mgr.installRoot()), "linux-amd64", "swd"))

	// Seed swd.db with critical state and verify zero data loss after rollback.
	dbContent := []byte("CRITICAL-FORGED-WAL-AND-OPERATIONS-STATE-v1.0.0")
	if err := os.MkdirAll(filepath.Dir(mgr.storePath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mgr.storePath(), dbContent, 0o600); err != nil {
		t.Fatal(err)
	}

	// Attempt upgrade to v1.1.0 whose forged crashes during HealthGate.
	_, src2 := fullManifestSource(t, "v1.1.0", signer)
	mgr.Source = src2
	mu.Lock()
	shouldCrash = true
	giveWayCalled = false
	mu.Unlock()
	ar.setVersion(runner.Stdout(`{"product":"somewhere","command":"forged","version":"v1.1.0","commit":"999999"}`))

	// Concurrently read ~/.local/bin/forge symlink target during flip + auto-rollback to prove no missing-link race.
	stopReaders := make(chan struct{})
	var readerWG sync.WaitGroup
	readerWG.Add(1)
	var missingErr error
	go func() {
		defer readerWG.Done()
		for {
			select {
			case <-stopReaders:
				return
			default:
				if _, err := os.Readlink(mgr.activePath()); err != nil {
					mu.Lock()
					if missingErr == nil {
						missingErr = err
					}
					mu.Unlock()
				}
			}
		}
	}()

	_, err = mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", ApplyDaemon: true})
	close(stopReaders)
	readerWG.Wait()

	if missingErr != nil {
		t.Fatalf("concurrent reader saw missing active symlink: %v", missingErr)
	}
	if !giveWayCalled {
		t.Fatal("give-way was not invoked")
	}
	if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_HEALTH_GATE_FAILED") {
		t.Fatalf("expected SW_UPDATE_HEALTH_GATE_FAILED, got %v", err)
	}

	// Verify current rolled back to v1.0.0 and swd.db is completely intact.
	assertLink(t, currentLink(mgr.installRoot()), first.ReleaseDir)
	assertLink(t, mgr.binPath("somewhere"), filepath.Join(currentLink(mgr.installRoot()), "linux-amd64", "somewhere"))
	assertLink(t, mgr.binPath("swd"), filepath.Join(currentLink(mgr.installRoot()), "linux-amd64", "swd"))
	gotDB, dbErr := os.ReadFile(mgr.storePath())
	if dbErr != nil || string(gotDB) != string(dbContent) {
		t.Fatalf("swd.db mutated or lost during rollback: got=%q err=%v", gotDB, dbErr)
	}

	// Verify host.upgrade.rolled_back evidence packet.
	rawEvidence, evErr := os.ReadFile(UpgradeEvidencePath(home))
	if evErr != nil {
		t.Fatalf("read upgrade-evidence.jsonl: %v", evErr)
	}
	var pkt UpgradeEvidence
	if err := json.Unmarshal(bytesTrimLastLine(rawEvidence), &pkt); err != nil {
		t.Fatalf("decode evidence: %v", err)
	}
	if pkt.Kind != EvidenceKindRolled || !pkt.RollbackOK || pkt.FromVersion != "v1.0.0" || pkt.ToVersion != "v1.1.0" || pkt.RollbackTarget != first.ReleaseDir {
		t.Fatalf("unexpected rollback evidence packet: %+v", pkt)
	}
}

func TestLegacyMigrationRollbackRoundTripAndNonCollidingCompanions(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	// Pre-populate legacy versions/v0.9.0/darwin-arm64/forge and unmanaged sw-machined.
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
	unmanagedMachined := filepath.Join(binDir, "sw-machined")
	if err := os.WriteFile(unmanagedMachined, []byte("operator-custom-machined"), 0o755); err != nil {
		t.Fatal(err)
	}

	signer := newTestSigner(t, "release@example.com")
	roots, src := fullManifestSource(t, "v1.0.0", signer)
	mgr := fixtureManager(home, "v1.0.0")
	mgr.Source = src
	mgr.TrustRoots = roots
	mgr.DiskAvailable = func(string) (uint64, error) { return 1 << 30, nil }

	res, err := mgr.Install(context.Background(), "v1.0.0")
	if err != nil {
		t.Fatalf("migrate from legacy install: %v", err)
	}
	assertLink(t, currentLink(mgr.installRoot()), res.ReleaseDir)
	assertLink(t, previousLink(mgr.installRoot()), legacyForge)
	assertLink(t, filepath.Join(binDir, "somewhere"), filepath.Join(currentLink(mgr.installRoot()), "darwin-arm64", "somewhere"))
	assertLink(t, filepath.Join(binDir, "sw-vpnd"), filepath.Join(currentLink(mgr.installRoot()), "darwin-arm64", "sw-vpnd"))

	// Unmanaged sw-machined must NOT be overwritten.
	gotMachined, err := os.ReadFile(unmanagedMachined)
	if err != nil || string(gotMachined) != "operator-custom-machined" {
		t.Fatalf("unmanaged sw-machined was modified: %q err=%v", gotMachined, err)
	}

	// Roll back to legacy v0.9.0 is blocked by the v1.0.0 stable floor unless --allow-downgrade is set.
	if _, err := mgr.Rollback(); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_ROLLBACK_BLOCKED") {
		t.Fatalf("expected SW_UPDATE_ROLLBACK_BLOCKED for legacy rollback below floor, got %v", err)
	}
	rb1, err := mgr.RollbackWithOptions(RollbackOptions{AllowDowngrade: true})
	if err != nil || rb1.Version != "v0.9.0" {
		t.Fatalf("first rollback to legacy: %+v err=%v", rb1, err)
	}
	assertLink(t, filepath.Join(binDir, "somewhere"), legacyForge)
	assertLink(t, previousLink(mgr.installRoot()), res.ReleaseDir)

	rb2, err := mgr.Rollback()
	if err != nil || rb2.Version != "v1.0.0" {
		t.Fatalf("second rollback to Stage 0: %+v err=%v", rb2, err)
	}
	assertLink(t, currentLink(mgr.installRoot()), res.ReleaseDir)
	assertLink(t, filepath.Join(binDir, "somewhere"), filepath.Join(currentLink(mgr.installRoot()), "darwin-arm64", "somewhere"))
}

func bytesTrimLastLine(raw []byte) []byte {
	trimmed := strings.TrimSpace(string(raw))
	lines := strings.Split(trimmed, "\n")
	return []byte(lines[len(lines)-1])
}
