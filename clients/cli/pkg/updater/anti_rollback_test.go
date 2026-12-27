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
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

type datedManifestSource struct {
	version   string
	channel   string
	buildDate string
	signer    testSigner
}

func (s datedManifestSource) Resolve(context.Context, string) (Release, error) {
	return Release{Version: s.version}, nil
}

func (s datedManifestSource) Download(_ context.Context, _ Release, dir string) error {
	plats := make(map[string]PlatformRelease, len(platforms))
	for _, platform := range platforms {
		payload := []byte("stub-" + s.version + "-" + platform)
		name := "somewhere_" + strings.ReplaceAll(platform, "-", "_") + ".tar.gz"
		archPath := filepath.Join(dir, name)
		if err := writeArchive(archPath, payload); err != nil {
			return err
		}
		archDigest, _, err := fileSHA256AndSize(archPath)
		if err != nil {
			return err
		}
		plats[platform] = PlatformRelease{
			Components: map[string]ComponentRelease{
				"somewhere": {
					Archive:       name,
					ArchiveSHA256: archDigest,
					Binary:        "somewhere",
					BinarySHA256:  sha256BytesHex(payload),
					Size:          int64(len(payload)),
				},
			},
		}
	}
	ch := s.channel
	if ch == "" {
		ch = version.ChannelOf(s.version)
		if ch == "" || ch == ChannelLocal {
			ch = ChannelStable
		}
	}
	manifest := ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       s.version,
		Channel:       ch,
		Commit:        "abcdef123456",
		BuildDate:     s.buildDate,
		Protocols:     DefaultProtocols(),
		Platforms:     plats,
	}
	canonical, err := EncodeReleaseManifest(manifest)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestFilename), canonical, 0o600); err != nil {
		return err
	}
	sig := signBytesForFixture(s.signer.priv, s.signer.pub, canonical)
	return os.WriteFile(filepath.Join(dir, ManifestSignatureFilename), sig, 0o600)
}

func newAntiRollbackManager(t *testing.T, home string, signer testSigner) *Manager {
	t.Helper()
	mgr := fixtureManager(home, "v1.0.0")
	mgr.TrustRoots = &TrustRootsConfig{
		SchemaVersion:       1,
		Namespace:           ReleaseNamespace,
		SupportedAlgorithms: []string{"ssh-ed25519"},
		Signers: []TrustRootSigner{{
			KeyID:         "test-key",
			Principal:     signer.principal,
			Algorithm:     "ssh-ed25519",
			Status:        "active",
			ValidFrom:     "2026-01-01T00:00:00Z",
			ValidUntil:    "2028-01-01T00:00:00Z",
			AllowedSigner: signer.allowedSigner,
		}},
	}
	mgr.Clock = fixedClock{now: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)}
	mgr.DiskAvailable = func(string) (uint64, error) { return 1 << 30, nil }
	return mgr
}

func TestAntiRollbackFloorEnforcedAcrossChannelsStagedAndRollback(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	signer := newTestSigner(t, "release@example.com")
	mgr := newAntiRollbackManager(t, home, signer)

	// 1. Install stable v1.2.0 (2026-12-20) -> records stable floor.
	mgr.Source = datedManifestSource{version: "v1.2.0", channel: ChannelStable, buildDate: "2026-12-20T00:00:00Z", signer: signer}
	if _, err := mgr.Install(context.Background(), "v1.2.0"); err != nil {
		t.Fatalf("install v1.2.0: %v", err)
	}
	wantFloor := mustParseRFC3339(t, "2026-12-20T00:00:00Z").Unix()
	var state UpdateState
	readJSONFile(t, mgr.updateStatePath(), &state)
	if state.State != StateCurrent || state.MinReleaseEpoch[ChannelStable] != wantFloor {
		t.Fatalf("expected state=current floor=%d, got %+v", wantFloor, state)
	}

	// 2. recordState() MUST preserve existing floors.
	if err := mgr.recordState(transactionInput{releaseVersion: "v1.3.0"}, StateApplying, nil, nil); err != nil {
		t.Fatalf("recordState: %v", err)
	}
	readJSONFile(t, mgr.updateStatePath(), &state)
	if state.MinReleaseEpoch[ChannelStable] != wantFloor {
		t.Fatalf("recordState clobbered floor: %+v", state)
	}

	// 3. Install older stable v1.1.0 (2026-12-10) -> blocked fail-closed!
	mgr.Source = datedManifestSource{version: "v1.1.0", channel: ChannelStable, buildDate: "2026-12-10T00:00:00Z", signer: signer}
	_, err := mgr.Install(context.Background(), "v1.1.0")
	assertCodedHint(t, err, reasonRollbackBlocked, "--allow-downgrade")

	// 4. Same-channel older semver at equal epoch -> blocked fail-closed!
	mgr.Source = datedManifestSource{version: "v1.1.5", channel: ChannelStable, buildDate: "2026-12-20T00:00:00Z", signer: signer}
	if err := mgr.clearStagedAndUpdateFloor(ReleaseManifest{Version: "v1.2.0", Channel: ChannelStable, BuildDate: "2026-12-20T00:00:00Z"}, false); err != nil {
		t.Fatalf("clearStagedAndUpdateFloor: %v", err)
	}
	_, err = mgr.Install(context.Background(), "v1.1.5")
	assertCodedHint(t, err, reasonRollbackBlocked, "--allow-downgrade")

	// 5. Different channel (beta) with older date is NOT blocked by stable floor.
	mgr.Source = datedManifestSource{version: "v1.0.0-beta.1", channel: ChannelBeta, buildDate: "2026-12-01T00:00:00Z", signer: signer}
	if _, err := mgr.Install(context.Background(), "v1.0.0-beta.1"); err != nil {
		t.Fatalf("beta channel should have independent floor, got %v", err)
	}
	readJSONFile(t, mgr.updateStatePath(), &state)
	if state.MinReleaseEpoch[ChannelStable] != wantFloor {
		t.Fatalf("beta install clobbered stable floor: %+v", state)
	}
	if state.MinReleaseEpoch[ChannelBeta] != mustParseRFC3339(t, "2026-12-01T00:00:00Z").Unix() {
		t.Fatalf("beta floor missing: %+v", state)
	}

	// 6. Install older stable v1.1.0 WITH AllowDowngrade=true succeeds and lowers stable floor.
	mgr.Source = datedManifestSource{version: "v1.1.0", channel: ChannelStable, buildDate: "2026-12-10T00:00:00Z", signer: signer}
	lowerRes, err := mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", AllowDowngrade: true})
	if err != nil {
		t.Fatalf("install v1.1.0 with AllowDowngrade: %v", err)
	}
	lowerFloor := mustParseRFC3339(t, "2026-12-10T00:00:00Z").Unix()
	readJSONFile(t, mgr.updateStatePath(), &state)
	if state.MinReleaseEpoch[ChannelStable] != lowerFloor {
		t.Fatalf("expected lowered stable floor %d, got %+v", lowerFloor, state)
	}

	// 7. Install newer stable v1.3.0 (2026-12-25) -> raises stable floor; previous is v1.1.0.
	mgr.Source = datedManifestSource{version: "v1.3.0", channel: ChannelStable, buildDate: "2026-12-25T00:00:00Z", signer: signer}
	if _, err := mgr.Install(context.Background(), "v1.3.0"); err != nil {
		t.Fatalf("install v1.3.0: %v", err)
	}

	// 8. InstallStaged of v1.1.0 without AllowDowngrade -> blocked!
	_, err = mgr.InstallStaged(context.Background(), InstallOptions{Staged: lowerRes.ReleaseDir})
	assertCodedHint(t, err, reasonRollbackBlocked, "--allow-downgrade")

	// 9. Rollback() without AllowDowngrade -> blocked!
	_, err = mgr.Rollback()
	assertCodedHint(t, err, reasonRollbackBlocked, "--allow-downgrade")

	// 10. RollbackWithOptions(AllowDowngrade: true) -> succeeds and lowers stable floor!
	rb, err := mgr.RollbackWithOptions(RollbackOptions{AllowDowngrade: true})
	if err != nil {
		t.Fatalf("RollbackWithOptions(AllowDowngrade: true): %v", err)
	}
	if rb.Version != "v1.1.0" {
		t.Fatalf("expected rollback to v1.1.0, got %+v", rb)
	}
	readJSONFile(t, mgr.updateStatePath(), &state)
	if state.MinReleaseEpoch[ChannelStable] != lowerFloor {
		t.Fatalf("expected rollback to lower stable floor to %d, got %+v", lowerFloor, state)
	}
}

func TestAntiRollbackFailsClosedOnCorruptOrSymlinkStateAndBadBuildDate(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	signer := newTestSigner(t, "release@example.com")
	mgr := newAntiRollbackManager(t, home, signer)
	mgr.Source = datedManifestSource{version: "v1.0.0", channel: ChannelStable, buildDate: "2026-12-20T00:00:00Z", signer: signer}

	if err := os.MkdirAll(mgr.installRoot(), 0o755); err != nil {
		t.Fatal(err)
	}
	// Corrupt JSON fails closed.
	if err := os.WriteFile(mgr.updateStatePath(), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := mgr.Install(context.Background(), "v1.0.0")
	assertCLIErrorCode(t, err, reasonStateUnreadable)

	// Symlinked update-state.json fails closed.
	realTarget := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(realTarget, []byte(`{"schema_version":1,"state":"current"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(mgr.updateStatePath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realTarget, mgr.updateStatePath()); err != nil {
		t.Fatal(err)
	}
	_, err = mgr.Install(context.Background(), "v1.0.0")
	assertCLIErrorCode(t, err, reasonStateUnreadable)

	// Unparseable build_date fails closed.
	if err := os.Remove(mgr.updateStatePath()); err != nil {
		t.Fatal(err)
	}
	mgr.Source = datedManifestSource{version: "v1.0.0", channel: ChannelStable, buildDate: "not-rfc3339", signer: signer}
	_, err = mgr.Install(context.Background(), "v1.0.0")
	assertCLIErrorCode(t, err, "SW_UPDATE_MANIFEST_INVALID")

	// Direct floor helpers must also fail closed on corrupt and symlinked update-state.json.
	if err := os.WriteFile(mgr.updateStatePath(), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.readUpdateStateFloors(); err == nil {
		t.Fatal("readUpdateStateFloors must fail on corrupt JSON")
	}
	if err := mgr.recordState(transactionInput{releaseVersion: "v1.0.0"}, StateApplying, nil, nil); err == nil {
		t.Fatal("recordState must fail on corrupt JSON instead of overwriting floors")
	}
	if err := mgr.clearStagedAndUpdateFloor(ReleaseManifest{Version: "v1.0.0", Channel: ChannelStable, BuildDate: "2026-12-20T00:00:00Z"}, false); err == nil {
		t.Fatal("clearStagedAndUpdateFloor must fail on corrupt JSON")
	}
	gotCorrupt, err := os.ReadFile(mgr.updateStatePath())
	if err != nil || string(gotCorrupt) != "{corrupt" {
		t.Fatalf("failed floor read must not overwrite update-state.json, got %q err=%v", gotCorrupt, err)
	}
}

func TestActivationFailsWhenFloorPersistenceFails(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	signer := newTestSigner(t, "release@example.com")
	mgr := newAntiRollbackManager(t, home, signer)

	// Case 1: update-state.json replaced by a directory so atomic write fails.
	if err := os.MkdirAll(mgr.updateStatePath(), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := ReleaseManifest{Version: "v1.2.0", Channel: ChannelStable, BuildDate: "2026-12-20T00:00:00Z"}
	res := &Result{Version: "v1.2.0", ActivePath: mgr.activePath(), ReleaseDir: filepath.Join(mgr.installRoot(), "releases", "v1.2.0-fake")}
	if err := mgr.finalizeActivation(transactionInput{releaseVersion: "v1.2.0", manifest: manifest}, res.ReleaseDir, res); err == nil {
		t.Fatal("finalizeActivation must fail when update-state.json cannot be persisted")
	}

	// Case 2: update-state.json replaced by a symlink fails closed on finalizeActivation.
	if err := os.RemoveAll(mgr.updateStatePath()); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(target, []byte(`{"schema_version":1,"state":"current"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, mgr.updateStatePath()); err != nil {
		t.Fatal(err)
	}
	if err := mgr.finalizeActivation(transactionInput{releaseVersion: "v1.2.0", manifest: manifest}, res.ReleaseDir, res); err == nil {
		t.Fatal("finalizeActivation must fail when update-state.json is a symlink")
	}
}

func TestSiblingAndBundleFailuresStillPersistAdvancedFloor(t *testing.T) {
	t.Parallel()
	// 1. Sibling restart failure after current/ flip and swd health gate.
	t.Run("sibling_failure", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		signer := newTestSigner(t, "release@example.com")
		roots, src1 := fullManifestSource(t, "v1.0.0", signer)
		mgr := newAntiRollbackManager(t, home, signer)
		mgr.HostOS, mgr.HostArch = "linux", "amd64"
		mgr.TrustRoots, mgr.Source = roots, src1
		mgr.PrivilegedTargets = map[string]string{}

		ar := &argRunner{
			checkStore: runner.Stdout(`{"readable":true,"opening":"existing"}`),
			versionOut: runner.Stdout(`{"product":"somewhere","command":"forged","version":"v1.0.0","commit":"abcdef"}`),
			hasVersion: true,
		}
		mgr.Runner = ar
		epoch := int64(1)
		activeBuild := "swd v0.9.0 000000"
		mgr.ReconcileSupervisor = func(context.Context, bool) (bool, error) { return false, nil }
		mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) {
			return &DaemonRunning{
				Daemon: "dmn_host", Build: activeBuild, Epoch: epoch, Serving: epoch,
				API: kernel.APIRange{Min: 8, Max: 8},
			}, nil
		}
		mgr.GiveWayDaemon = func(context.Context, string, string) error {
			epoch++
			activeBuild = "swd v1.0.0 abcdef"
			return nil
		}
		mgr.RestartSiblings = func(context.Context) ([]SiblingRestartResult, error) {
			return nil, errors.New("sw-artifact-cache restart boom")
		}

		// Use dated manifest source with swd so build_date epoch is non-zero.
		mgr.Source = datedDaemonSource{version: "v1.0.0", channel: ChannelStable, buildDate: "2026-12-20T00:00:00Z", signer: signer}
		_, err := mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.0.0", ApplyDaemon: true})
		assertCLIErrorCode(t, err, siblingRestartFailedCode)

		wantFloor := mustParseRFC3339(t, "2026-12-20T00:00:00Z").Unix()
		var state UpdateState
		readJSONFile(t, mgr.updateStatePath(), &state)
		if state.State != StateError || state.MinReleaseEpoch[ChannelStable] != wantFloor {
			t.Fatalf("expected state=error with persisted floor=%d, got %+v", wantFloor, state)
		}
	})

	// 2. Bundle upgrade failure after current/ flip and swd health gate.
	t.Run("bundle_failure", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		signer := newTestSigner(t, "release@example.com")
		mgr := newAntiRollbackManager(t, home, signer)
		mgr.HostOS, mgr.HostArch = "linux", "amd64"
		mgr.PrivilegedTargets = map[string]string{}

		bundleID := "sw-kind-floor"
		bundleRoot := filepath.Join(home, ".local", "state", "somewhere", "bundles", bundleID)
		activeGen := filepath.Join(bundleRoot, strings.Repeat("a", 64))
		if err := os.MkdirAll(activeGen, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bundleRoot, ".current"), []byte(strings.Repeat("a", 64)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		releaseDir := filepath.Join(mgr.installRoot(), "releases", "v1.2.0-fake")
		plat := PlatformRelease{
			Bundles: map[string]BundleReleaseEntry{
				bundleID: {Bundle: bundleID, Version: "1.2.0", ExecutableName: bundleID},
			},
		}
		in := transactionInput{
			releaseVersion: "v1.2.0",
			manifest: ReleaseManifest{
				SchemaVersion: ManifestSchemaVersion,
				Version:       "v1.2.0",
				Channel:       ChannelStable,
				BuildDate:     "2026-12-22T00:00:00Z",
			},
		}
		res := &Result{Version: "v1.2.0", ActivePath: mgr.activePath(), ReleaseDir: releaseDir}
		if err := mgr.upgradeBundlesAndFinalize(context.Background(), releaseDir, plat, in, res); err == nil {
			t.Fatal("expected bundle upgrade failure")
		}
		wantFloor := mustParseRFC3339(t, "2026-12-22T00:00:00Z").Unix()
		var state UpdateState
		readJSONFile(t, mgr.updateStatePath(), &state)
		if state.State != StateError || state.MinReleaseEpoch[ChannelStable] != wantFloor {
			t.Fatalf("expected state=error with persisted floor=%d, got %+v", wantFloor, state)
		}
	})
}

func TestUpgradeReceiptsBoundedRingAndPermissionsAndSymlinkRefusal(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	for i := range 60 {
		err := AppendUpgradeReceipt(home, UpgradeReceipt{
			Timestamp:    "2026-12-27T12:00:00Z",
			HostOS:       "linux",
			HostArch:     "amd64",
			FromVersion:  "v1.0.0",
			ToVersion:    "v1.1.0",
			FromDigest:   "sha256:aa",
			ToDigest:     "sha256:bb",
			Channel:      ChannelStable,
			DurationMS:   int64(i),
			HealthGateMS: 10,
			RolledBack:   false,
			Reason:       UpgradeReceiptReasonOK,
		})
		if err != nil {
			t.Fatalf("append receipt %d: %v", i, err)
		}
	}
	path := UpgradeReceiptsPath(home)
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("expected 0600 mode on upgrade-receipts.jsonl, got %o", mode)
	}
	receipts := readReceipts(t, home)
	if len(receipts) != MaxUpgradeReceipts {
		t.Fatalf("expected ring buffer capped at %d, got %d", MaxUpgradeReceipts, len(receipts))
	}
	if receipts[0].DurationMS != 10 || receipts[len(receipts)-1].DurationMS != 59 {
		t.Fatalf("expected oldest kept=10 newest=59, got %d..%d", receipts[0].DurationMS, receipts[len(receipts)-1].DurationMS)
	}

	// Refuse symlinked upgrade-receipts.jsonl.
	linkHome := t.TempDir()
	linkDir := filepath.Dir(UpgradeReceiptsPath(linkHome))
	if err := os.MkdirAll(linkDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, UpgradeReceiptsPath(linkHome)); err != nil {
		t.Fatal(err)
	}
	if err := AppendUpgradeReceipt(linkHome, UpgradeReceipt{Reason: UpgradeReceiptReasonOK}); err == nil {
		t.Fatal("expected symlink refusal for upgrade-receipts.jsonl")
	}

	// Negative durations are clamped to 0.
	negHome := t.TempDir()
	if err := AppendUpgradeReceipt(negHome, UpgradeReceipt{
		Timestamp:    "2026-12-27T12:00:00Z",
		DurationMS:   -50,
		HealthGateMS: -10,
		Reason:       UpgradeReceiptReasonOK,
	}); err != nil {
		t.Fatalf("append receipt with negative durations: %v", err)
	}
	negReceipts := readReceipts(t, negHome)
	if len(negReceipts) != 1 || negReceipts[0].DurationMS != 0 || negReceipts[0].HealthGateMS != 0 {
		t.Fatalf("expected clamped durations (0, 0), got %+v", negReceipts)
	}

	// 1 MiB byte-cap parity: dropping oldest receipts keeps file strictly <= 1 MiB.
	if MaxUpgradeReceiptsBytes != 1<<20 {
		t.Fatalf("expected MaxUpgradeReceiptsBytes = 1 MiB (%d), got %d", 1<<20, MaxUpgradeReceiptsBytes)
	}
	capHome := t.TempDir()
	bigDetail := strings.Repeat("d", 120*1024) // ~120 KiB each -> 12 receipts > 1 MiB
	for i := range 12 {
		if err := AppendUpgradeReceipt(capHome, UpgradeReceipt{
			Timestamp:  "2026-12-27T12:00:00Z",
			DurationMS: int64(i),
			Detail:     bigDetail,
			Reason:     UpgradeReceiptReasonOK,
		}); err != nil {
			t.Fatalf("append large receipt %d: %v", i, err)
		}
	}
	capInfo, err := os.Lstat(UpgradeReceiptsPath(capHome))
	if err != nil {
		t.Fatal(err)
	}
	if capInfo.Size() > MaxUpgradeReceiptsBytes {
		t.Fatalf("upgrade-receipts.jsonl exceeded 1 MiB cap: %d > %d", capInfo.Size(), MaxUpgradeReceiptsBytes)
	}
	capReceipts := readReceipts(t, capHome)
	if len(capReceipts) >= 12 || len(capReceipts) == 0 {
		t.Fatalf("expected oldest receipts trimmed under 1 MiB cap, got %d", len(capReceipts))
	}
	if capReceipts[len(capReceipts)-1].DurationMS != 11 {
		t.Fatalf("expected newest receipt (11) kept, got %d", capReceipts[len(capReceipts)-1].DurationMS)
	}
	// Single receipt larger than 1 MiB is refused.
	if err := AppendUpgradeReceipt(capHome, UpgradeReceipt{
		Detail: strings.Repeat("x", MaxUpgradeReceiptsBytes),
		Reason: UpgradeReceiptReasonOK,
	}); err == nil {
		t.Fatal("expected single oversized receipt (> 1 MiB) to fail")
	}
}

func TestSymlinkedUpgradeReceiptsErrorsOnActivationAndRollback(t *testing.T) {
	t.Parallel()
	// 1. Activation path (finalizeActivation) must return an error when receipts path is symlinked.
	home := t.TempDir()
	signer := newTestSigner(t, "release@example.com")
	mgr := newAntiRollbackManager(t, home, signer)
	mgr.HostOS, mgr.HostArch = "linux", "amd64"
	mgr.PrivilegedTargets = map[string]string{}
	mgr.Source = datedManifestSource{version: "v1.1.0", channel: ChannelStable, buildDate: "2026-12-20T00:00:00Z", signer: signer}

	target := filepath.Join(t.TempDir(), "receipts.jsonl")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(UpgradeReceiptsPath(home)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, UpgradeReceiptsPath(home)); err != nil {
		t.Fatal(err)
	}
	_, err := mgr.Install(context.Background(), "v1.1.0")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected activation error surfacing symlinked upgrade-receipts.jsonl, got %v", err)
	}

	// 2. Rollback path (autoRollback) must surface symlinked receipt error via joined cause.
	rbHome := t.TempDir()
	rbMgr := newAntiRollbackManager(t, rbHome, signer)
	rbMgr.HostOS, rbMgr.HostArch = "linux", "amd64"
	rbMgr.PrivilegedTargets = map[string]string{}
	rbMgr.StopDaemon = func(context.Context) error { return nil }
	rbMgr.StartPreviousDaemon = func(context.Context) error { return nil }
	rbMgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) { return nil, errors.New("dead") }
	if err := os.MkdirAll(filepath.Dir(UpgradeReceiptsPath(rbHome)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, UpgradeReceiptsPath(rbHome)); err != nil {
		t.Fatal(err)
	}
	_, err = rbMgr.autoRollback(context.Background(), linkSnapshot{}, filepath.Join(rbMgr.installRoot(), "releases", "v1.1.0-fake"), "v1.0.0", transactionInput{
		releaseVersion: "v1.1.0",
		manifest:       ReleaseManifest{Version: "v1.1.0", Channel: ChannelStable},
	}, "", nil, false, errors.New("health gate failed"))
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected autoRollback error surfacing symlinked upgrade-receipts.jsonl, got %v", err)
	}
}

func TestRollbackFailsClosedOnMissingMalformedManifestAndLegacyFloor(t *testing.T) {
	t.Parallel()

	t.Run("missing_stage0_manifest", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		signer := newTestSigner(t, "release@example.com")
		mgr := newAntiRollbackManager(t, home, signer)

		mgr.Source = datedManifestSource{version: "v1.1.0", channel: ChannelStable, buildDate: "2026-12-10T00:00:00Z", signer: signer}
		prevRes, err := mgr.Install(context.Background(), "v1.1.0")
		if err != nil {
			t.Fatalf("install v1.1.0: %v", err)
		}
		mgr.Source = datedManifestSource{version: "v1.2.0", channel: ChannelStable, buildDate: "2026-12-20T00:00:00Z", signer: signer}
		curRes, err := mgr.Install(context.Background(), "v1.2.0")
		if err != nil {
			t.Fatalf("install v1.2.0: %v", err)
		}

		// Delete previous release-manifest.json.
		if err := os.Remove(filepath.Join(prevRes.ReleaseDir, ManifestFilename)); err != nil {
			t.Fatal(err)
		}
		wantActive := filepath.Join(currentLink(mgr.installRoot()), mgr.platform(), "somewhere")

		_, err = mgr.Rollback()
		assertCLIErrorCode(t, err, "SW_UPDATE_MANIFEST_MISSING")
		assertLink(t, currentLink(mgr.installRoot()), curRes.ReleaseDir)
		assertLink(t, previousLink(mgr.installRoot()), prevRes.ReleaseDir)
		assertLink(t, mgr.activePath(), wantActive)

		_, err = mgr.RollbackWithOptions(RollbackOptions{AllowDowngrade: true})
		assertCLIErrorCode(t, err, "SW_UPDATE_MANIFEST_MISSING")
		assertLink(t, currentLink(mgr.installRoot()), curRes.ReleaseDir)
		assertLink(t, previousLink(mgr.installRoot()), prevRes.ReleaseDir)
		assertLink(t, mgr.activePath(), wantActive)
	})

	t.Run("malformed_stage0_manifest", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		signer := newTestSigner(t, "release@example.com")
		mgr := newAntiRollbackManager(t, home, signer)

		mgr.Source = datedManifestSource{version: "v1.1.0", channel: ChannelStable, buildDate: "2026-12-10T00:00:00Z", signer: signer}
		prevRes, err := mgr.Install(context.Background(), "v1.1.0")
		if err != nil {
			t.Fatalf("install v1.1.0: %v", err)
		}
		mgr.Source = datedManifestSource{version: "v1.2.0", channel: ChannelStable, buildDate: "2026-12-20T00:00:00Z", signer: signer}
		curRes, err := mgr.Install(context.Background(), "v1.2.0")
		if err != nil {
			t.Fatalf("install v1.2.0: %v", err)
		}

		// Corrupt previous release-manifest.json.
		if err := os.WriteFile(filepath.Join(prevRes.ReleaseDir, ManifestFilename), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		wantActive := filepath.Join(currentLink(mgr.installRoot()), mgr.platform(), "somewhere")

		_, err = mgr.Rollback()
		assertCLIErrorCode(t, err, "SW_UPDATE_MANIFEST_INVALID")
		assertLink(t, currentLink(mgr.installRoot()), curRes.ReleaseDir)
		assertLink(t, previousLink(mgr.installRoot()), prevRes.ReleaseDir)
		assertLink(t, mgr.activePath(), wantActive)

		_, err = mgr.RollbackWithOptions(RollbackOptions{AllowDowngrade: true})
		assertCLIErrorCode(t, err, "SW_UPDATE_MANIFEST_INVALID")
		assertLink(t, currentLink(mgr.installRoot()), curRes.ReleaseDir)
		assertLink(t, previousLink(mgr.installRoot()), prevRes.ReleaseDir)
		assertLink(t, mgr.activePath(), wantActive)
	})

	t.Run("symlink_stage0_manifest", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		signer := newTestSigner(t, "release@example.com")
		mgr := newAntiRollbackManager(t, home, signer)

		mgr.Source = datedManifestSource{version: "v1.1.0", channel: ChannelStable, buildDate: "2026-12-10T00:00:00Z", signer: signer}
		prevRes, err := mgr.Install(context.Background(), "v1.1.0")
		if err != nil {
			t.Fatalf("install v1.1.0: %v", err)
		}
		mgr.Source = datedManifestSource{version: "v1.2.0", channel: ChannelStable, buildDate: "2026-12-20T00:00:00Z", signer: signer}
		curRes, err := mgr.Install(context.Background(), "v1.2.0")
		if err != nil {
			t.Fatalf("install v1.2.0: %v", err)
		}

		manifestPath := filepath.Join(prevRes.ReleaseDir, ManifestFilename)
		raw, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		external := filepath.Join(t.TempDir(), ManifestFilename)
		if err := os.WriteFile(external, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(manifestPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(external, manifestPath); err != nil {
			t.Fatal(err)
		}
		wantActive := filepath.Join(currentLink(mgr.installRoot()), mgr.platform(), "somewhere")

		_, err = mgr.Rollback()
		assertCLIErrorCode(t, err, "SW_UPDATE_MANIFEST_INVALID")
		assertLink(t, currentLink(mgr.installRoot()), curRes.ReleaseDir)
		assertLink(t, previousLink(mgr.installRoot()), prevRes.ReleaseDir)
		assertLink(t, mgr.activePath(), wantActive)
	})

	t.Run("legacy_target_blocked_by_channel_floor", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		signer := newTestSigner(t, "release@example.com")
		mgr := newAntiRollbackManager(t, home, signer)

		legacyForge := filepath.Join(mgr.installRoot(), "versions", "v0.9.0", mgr.platform(), "forge")
		if err := os.MkdirAll(filepath.Dir(legacyForge), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacyForge, []byte("legacy-v0.9.0"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(mgr.activePath()), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(legacyForge, mgr.activePath()); err != nil {
			t.Fatal(err)
		}

		// Install dated stable v1.2.0 to record a positive stable floor while previous -> legacy v0.9.0.
		mgr.Source = datedManifestSource{version: "v1.2.0", channel: ChannelStable, buildDate: "2026-12-20T00:00:00Z", signer: signer}
		curRes, err := mgr.Install(context.Background(), "v1.2.0")
		if err != nil {
			t.Fatalf("install v1.2.0: %v", err)
		}
		wantActive := filepath.Join(currentLink(mgr.installRoot()), mgr.platform(), "somewhere")

		// Without AllowDowngrade: refused with SW_UPDATE_ROLLBACK_BLOCKED and links unchanged.
		_, err = mgr.Rollback()
		assertCodedHint(t, err, reasonRollbackBlocked, "--allow-downgrade")
		assertLink(t, currentLink(mgr.installRoot()), curRes.ReleaseDir)
		assertLink(t, previousLink(mgr.installRoot()), legacyForge)
		assertLink(t, mgr.activePath(), wantActive)

		// With AllowDowngrade: true: rollback succeeds.
		rb, err := mgr.RollbackWithOptions(RollbackOptions{AllowDowngrade: true})
		if err != nil {
			t.Fatalf("RollbackWithOptions(AllowDowngrade: true) to legacy target: %v", err)
		}
		if rb.Version != "v0.9.0" {
			t.Fatalf("expected rollback to v0.9.0, got %+v", rb)
		}
		assertLink(t, mgr.activePath(), legacyForge)
		assertLink(t, previousLink(mgr.installRoot()), curRes.ReleaseDir)
	})

	t.Run("mismatched_stage0_manifest_digest", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		signer := newTestSigner(t, "release@example.com")
		mgr := newAntiRollbackManager(t, home, signer)

		mgr.Source = datedManifestSource{version: "v1.1.0", channel: ChannelStable, buildDate: "2026-12-10T00:00:00Z", signer: signer}
		prevRes, err := mgr.Install(context.Background(), "v1.1.0")
		if err != nil {
			t.Fatalf("install v1.1.0: %v", err)
		}
		mgr.Source = datedManifestSource{version: "v1.2.0", channel: ChannelStable, buildDate: "2026-12-20T00:00:00Z", signer: signer}
		curRes, err := mgr.Install(context.Background(), "v1.2.0")
		if err != nil {
			t.Fatalf("install v1.2.0: %v", err)
		}

		// Overwrite previous's release-manifest.json with v1.2.0's valid newer manifest so a
		// swapped manifest from another release would satisfy the floor check if directory
		// version+digest parity were not verified before switching links.
		newerManifest, err := os.ReadFile(filepath.Join(curRes.ReleaseDir, ManifestFilename))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(prevRes.ReleaseDir, ManifestFilename), newerManifest, 0o600); err != nil {
			t.Fatal(err)
		}
		wantActive := filepath.Join(currentLink(mgr.installRoot()), mgr.platform(), "somewhere")

		_, err = mgr.Rollback()
		assertCLIErrorCode(t, err, "SW_UPDATE_INSTALLED_MISMATCH")
		assertLink(t, currentLink(mgr.installRoot()), curRes.ReleaseDir)
		assertLink(t, previousLink(mgr.installRoot()), prevRes.ReleaseDir)
		assertLink(t, mgr.activePath(), wantActive)

		_, err = mgr.RollbackWithOptions(RollbackOptions{AllowDowngrade: true})
		assertCLIErrorCode(t, err, "SW_UPDATE_INSTALLED_MISMATCH")
		assertLink(t, currentLink(mgr.installRoot()), curRes.ReleaseDir)
		assertLink(t, previousLink(mgr.installRoot()), prevRes.ReleaseDir)
		assertLink(t, mgr.activePath(), wantActive)
	})
}

func TestInstallLocalFromSignedReleaseEnforcesAntiRollbackAndAllowDowngrade(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	signer := newTestSigner(t, "release@example.com")
	mgr := newAntiRollbackManager(t, home, signer)

	// Install newer stable v1.2.0 first to establish floor at 2026-12-20T00:00:00Z.
	mgr.Source = datedManifestSource{version: "v1.2.0", channel: ChannelStable, buildDate: "2026-12-20T00:00:00Z", signer: signer}
	curRes, err := mgr.Install(context.Background(), "v1.2.0")
	if err != nil {
		t.Fatalf("install v1.2.0: %v", err)
	}
	wantFloorNew := mustParseRFC3339(t, "2026-12-20T00:00:00Z").Unix()
	wantFloorOld := mustParseRFC3339(t, "2026-12-10T00:00:00Z").Unix()

	// Build a valid signed local directory for older stable v1.1.0 (2026-12-10T00:00:00Z).
	fromDir := t.TempDir()
	oldSrc := datedManifestSource{version: "v1.1.0", channel: ChannelStable, buildDate: "2026-12-10T00:00:00Z", signer: signer}
	if err := oldSrc.Download(context.Background(), Release{Version: "v1.1.0"}, fromDir); err != nil {
		t.Fatalf("prepare signed older dist: %v", err)
	}
	manifestRaw, err := os.ReadFile(filepath.Join(fromDir, ManifestFilename))
	if err != nil {
		t.Fatal(err)
	}
	manifest, _, _, _, err := ParseReleaseManifest(manifestRaw)
	if err != nil {
		t.Fatal(err)
	}
	for plat, pr := range manifest.Platforms {
		for comp, entry := range pr.Components {
			if err := extractComponent(filepath.Join(fromDir, entry.Archive), comp, filepath.Join(fromDir, plat, comp)); err != nil {
				t.Fatalf("extract %s/%s: %v", plat, comp, err)
			}
		}
	}

	// Default --from of older signed stable release MUST fail with SW_UPDATE_ROLLBACK_BLOCKED.
	_, err = mgr.InstallWithOptions(context.Background(), InstallOptions{From: fromDir})
	assertCodedHint(t, err, reasonRollbackBlocked, "--allow-downgrade")
	assertLink(t, currentLink(mgr.installRoot()), curRes.ReleaseDir)
	floors, err := mgr.readUpdateStateFloors()
	if err != nil || floors[ChannelStable] != wantFloorNew {
		t.Fatalf("expected floor unchanged at %d after refused --from, got %+v err=%v", wantFloorNew, floors, err)
	}

	// Explicit --from --allow-downgrade MUST succeed and lower the stable channel floor to v1.1.0.
	downRes, err := mgr.InstallWithOptions(context.Background(), InstallOptions{From: fromDir, AllowDowngrade: true})
	if err != nil {
		t.Fatalf("InstallWithOptions(--from --allow-downgrade): %v", err)
	}
	if downRes.Version != "v1.1.0" {
		t.Fatalf("expected v1.1.0, got %+v", downRes)
	}
	floors, err = mgr.readUpdateStateFloors()
	if err != nil || floors[ChannelStable] != wantFloorOld {
		t.Fatalf("expected floor lowered to %d after --from --allow-downgrade, got %+v err=%v", wantFloorOld, floors, err)
	}
}

func assertCodedHint(t *testing.T, err error, wantCode, wantHint string) {
	t.Helper()
	assertCLIErrorCode(t, err, wantCode)
	var coded *clierror.Error
	if errors.As(err, &coded) && !strings.Contains(coded.Hint, wantHint) {
		t.Fatalf("expected hint containing %q, got %q", wantHint, coded.Hint)
	}
}

func mustParseRFC3339(t *testing.T, raw string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return ts
}

func readReceipts(t *testing.T, home string) []UpgradeReceipt {
	t.Helper()
	raw, err := os.ReadFile(UpgradeReceiptsPath(home))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read receipts: %v", err)
	}
	var out []UpgradeReceipt
	for _, line := range nonEmptyTestLines(string(raw)) {
		var r UpgradeReceipt
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("corrupt receipt JSON line %q: %v", line, err)
		}
		out = append(out, r)
	}
	return out
}
