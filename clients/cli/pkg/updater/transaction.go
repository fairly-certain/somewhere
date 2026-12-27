package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"golang.org/x/sys/unix"
)

const (
	DefaultHealthGateTimeout = 15 * time.Second
	// DefaultGiveWayWait bounds how long the gate waits for the old forged to finish giving
	// way: give-way finishes the effects in flight, such as a person's exec, and systemd's
	// stop timeout for swd.service is 90 s. The 15 s for the new forged count from the
	// moment the old one stops answering.
	DefaultGiveWayWait       = 3 * time.Minute
	DefaultHealthGatePoll    = 250 * time.Millisecond
	DiskPreflightMarginBytes = uint64(64 << 20) // 64 MiB

	daemonAPIContractV8 = 8
	daemonAPIHeader     = "X-Sw-API"
	daemonSystemdUnit   = "swd.service"
	daemonSystemdSocket = "swd.socket"
	daemonLaunchdLabel  = "dev.fairlycertain.somewhere.swd"
)

type realClock struct{}

func (realClock) Now() time.Time                         { return time.Now() }
func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// DaemonRunning describes a live forged instance answering on the local Unix socket.
type DaemonRunning struct {
	Daemon  string          `json:"daemon" yaml:"daemon"`
	Build   string          `json:"build" yaml:"build"`
	Epoch   int64           `json:"epoch" yaml:"epoch"`
	Serving int64           `json:"serving_epoch" yaml:"serving_epoch"`
	API     kernel.APIRange `json:"api" yaml:"api"`
}

func (r *DaemonRunning) speaksV8() bool {
	return r.API.Min <= daemonAPIContractV8 && daemonAPIContractV8 <= r.API.Max
}

func (r *DaemonRunning) succeeds(before *DaemonRunning) bool {
	if before == nil {
		return true
	}
	if r.Daemon != before.Daemon {
		return true
	}
	return r.Serving > before.Serving && r.Epoch > before.Epoch
}

type transactionInput struct {
	releaseVersion  string
	releaseDirName  string
	manifest        ReleaseManifest
	canonicalBytes  []byte
	sigBytes        []byte
	manifestDigest  string
	signerPrincipal string
	sourceDir       string
	applyDaemon     bool
	stageOnly       bool
	waitForDrain    bool
	ifIdle          bool
	returnChannel   string
	allowDowngrade  bool
	txStart         time.Time
	fromDigest      string
	healthGateMS    int64
}

func (m *Manager) clock() Clock {
	if m.Clock != nil {
		return m.Clock
	}
	return realClock{}
}

func (m *Manager) healthGateTimeout() time.Duration {
	if m.HealthGateTimeout > 0 {
		return m.HealthGateTimeout
	}
	return DefaultHealthGateTimeout
}

func (m *Manager) healthGatePoll() time.Duration {
	if m.HealthGatePoll > 0 {
		return m.HealthGatePoll
	}
	return DefaultHealthGatePoll
}

func (m *Manager) socketPath() string {
	if m.DaemonSocket != "" {
		return m.DaemonSocket
	}
	return filepath.Join(m.HomeDir, ".local", "state", "somewhere", "sw-api.sock")
}

func (m *Manager) storePath() string {
	if m.StorePath != "" {
		return m.StorePath
	}
	return filepath.Join(m.HomeDir, ".local", "state", "somewhere", "swd.db")
}

func (m *Manager) diskAvailable(path string) (uint64, error) {
	if m.DiskAvailable != nil {
		return m.DiskAvailable(path)
	}
	return defaultDiskAvailable(path)
}

func defaultDiskAvailable(path string) (uint64, error) {
	cur := filepath.Clean(path)
	for {
		if _, err := os.Stat(cur); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	var stat unix.Statfs_t
	if err := unix.Statfs(cur, &stat); err != nil {
		return 0, err
	}
	if stat.Bsize <= 0 {
		return 0, fmt.Errorf("invalid filesystem block size %d", stat.Bsize)
	}
	return stat.Bavail * uint64(stat.Bsize), nil
}

func (m *Manager) preflightDiskSpace(manifest ReleaseManifest, extraBytes int) error {
	var totalBytes uint64
	if extraBytes > 0 {
		totalBytes += uint64(extraBytes)
	}
	for _, plat := range manifest.Platforms {
		for _, comp := range plat.Components {
			if comp.Size > 0 {
				totalBytes += uint64(comp.Size)
			}
		}
	}
	required := 2*totalBytes + DiskPreflightMarginBytes
	avail, err := m.diskAvailable(m.installRoot())
	if err != nil {
		return clierror.New("SW_UPDATE_DISK_SPACE", "cannot determine available disk space for release install").WithCause(err)
	}
	if avail < required {
		return clierror.New("SW_UPDATE_DISK_SPACE",
			fmt.Sprintf("insufficient disk space for release install: need %d bytes, have %d bytes", required, avail)).
			WithHint("Free disk space under " + m.installRoot() + " and retry")
	}
	return nil
}

func (m *Manager) runHostTransaction(ctx context.Context, in transactionInput) (Result, error) {
	if in.txStart.IsZero() {
		in.txStart = m.clock().Now()
	}
	in.fromDigest = m.currentInstalledDigest()

	// 1. Preflight disk space BEFORE staging release into installRoot.
	if err := m.preflightDiskSpace(in.manifest, len(in.canonicalBytes)+len(in.sigBytes)); err != nil {
		return Result{}, err
	}

	// 2. Stage immutable release directory under releases/<version>-<digest12>/.
	releaseDir, err := stageAndCommitRelease(m.installRoot(), in.releaseDirName, in.canonicalBytes, in.sigBytes, in.manifest, in.sourceDir)
	if err != nil {
		return Result{}, err
	}

	if err := m.writeStaged(in, releaseDir); err != nil {
		return Result{}, err
	}
	staged := Result{Version: in.releaseVersion, ActivePath: m.activePath(), ReleaseDir: releaseDir, ManifestDigest: in.manifestDigest, SignerPrincipal: in.signerPrincipal, Staged: true}

	// 2b. --stage-only stops here: the release is verified and committed, nothing is current.
	if in.stageOnly {
		if err := m.recordState(in, StateStaged, nil, nil); err != nil {
			return Result{}, err
		}
		return m.withPrivileged(staged, releaseDir, in)
	}

	// 3. Preflight links before touching anything active.
	if _, err := m.preflightLinks(releaseDir, in.applyDaemon); err != nil {
		return Result{}, err
	}

	// 3b. --if-idle defers an apply while an interactive session or a sign-in is live.
	if in.ifIdle {
		reason, err := m.idleGate(ctx)
		if err != nil {
			return Result{}, err
		}
		if reason != "" {
			if err := m.recordState(in, StateStaged, nil, nil); err != nil {
				return Result{}, err
			}
			staged.Deferred, staged.DeferReason = true, reason
			return m.withPrivileged(staged, releaseDir, in)
		}
	}

	platform := m.platform()
	platRelease := in.manifest.Platforms[platform]
	daemonComp := "swd"
	_, hasForged := platRelease.Components[daemonComp]
	if !hasForged {
		if _, ok := platRelease.Components["forged"]; ok {
			daemonComp = "forged"
			hasForged = true
		}
	}
	storePath := m.storePath()
	_, storeStatErr := os.Stat(storePath)
	storeExists := storeStatErr == nil
	fromVersion := m.currentInstalledVersion()

	// 4. Preflight swd --check-store BEFORE flipping `current` whenever swd is in
	// the staged release AND (ApplyDaemon is true OR swd.db exists).
	stagedForged := filepath.Join(releaseDir, platform, daemonComp)
	if _, packaged := in.manifest.Platforms[platform].Components["sw-kind-docker"]; packaged {
		dir := filepath.Dir(stagedForged)
		if err := PrepareDockerBundle(ctx, dir, dir); err != nil {
			return Result{}, err
		}
	}
	waited := false
	if hasForged && (in.applyDaemon || storeExists) {
		var err error
		waited, err = m.drainStore(ctx, in, func(quiet bool) error {
			return m.preflightDaemonStore(ctx, stagedForged, storePath, fromVersion, in.manifest.Version, in.manifestDigest, quiet)
		})
		if err != nil {
			if _, pinned := pinnedFailure(err); pinned {
				if stateErr := m.recordState(in, StateError, extractPinnedOperations(err.Error()), &UpdateStateError{Reason: reasonDaemonPinned, Message: "Operations in flight pin the running forged build"}); stateErr != nil {
					return Result{}, errors.Join(err, stateErr)
				}
			}
			return Result{}, err
		}
		// A drain can take minutes; someone may have come back in the meantime.
		if waited && in.ifIdle {
			reason, err := m.idleGate(ctx)
			if err != nil {
				return Result{}, err
			}
			if reason != "" {
				if err := m.recordState(in, StateStaged, nil, nil); err != nil {
					return Result{}, err
				}
				staged.Deferred, staged.DeferReason, staged.WaitedForDrain = true, reason, true
				return m.withPrivileged(staged, releaseDir, in)
			}
		}
	}
	if err := m.recordState(in, StateApplying, nil, nil); err != nil {
		return Result{}, err
	}

	daemonManaged := m.isDaemonManaged(ctx)
	var beforeDaemon *DaemonRunning
	expectedBuild := ""
	if hasForged && (in.applyDaemon || daemonManaged) {
		beforeDaemon, _ = m.probeDaemon(ctx)
		expectedBuild = m.stagedDaemonBuild(ctx, stagedForged)
	}

	// 5. Flip `current`, `previous`, and `~/.local/bin/*` symlinks atomically.
	result, snap, err := m.activateRelease(releaseDir, in.releaseVersion, in.manifest, in.applyDaemon, daemonManaged)
	if err != nil {
		if stateErr := m.recordState(in, StateError, nil, &UpdateStateError{Reason: "SW_UPDATE_ACTIVATE_FAILED", Message: err.Error()}); stateErr != nil {
			return Result{}, errors.Join(err, stateErr)
		}
		return Result{}, err
	}
	result.ManifestDigest = in.manifestDigest
	result.SignerPrincipal = in.signerPrincipal
	result.WaitedForDrain = waited

	// 6. If no daemon is managed and --apply-daemon was not requested (or no forged in release),
	//    still upgrade already-enabled first-party bundles before finalizing.
	if !hasForged || (!in.applyDaemon && !daemonManaged) {
		if err := m.upgradeBundlesAndFinalize(ctx, releaseDir, platRelease, in, &result); err != nil {
			return Result{}, err
		}
		return m.withPrivileged(result, releaseDir, in)
	}

	// 7. Reconcile supervisors & give way.
	stopped, err := m.reconcileAndGiveWay(ctx, in.applyDaemon, beforeDaemon)
	if err != nil {
		return m.autoRollback(ctx, snap, releaseDir, fromVersion, in, expectedBuild, beforeDaemon, stopped, err)
	}

	// 8. Health gate (15s default, injectable Clock).
	hgStart := m.clock().Now()
	err = m.waitForDaemonHealth(ctx, beforeDaemon, expectedBuild)
	in.healthGateMS = max(0, m.clock().Now().Sub(hgStart).Milliseconds())
	if err != nil {
		return m.autoRollback(ctx, snap, releaseDir, fromVersion, in, expectedBuild, beforeDaemon, stopped, err)
	}

	// 9. Restart managed sibling units (e.g. sw-artifact-cache) executing from current/.
	siblingResults, err := m.restartSiblings(ctx)
	if err != nil {
		msg := err.Error()
		// current/ is already flipped and swd already passed its health gate; keep
		// component receipts, dev-override.json, and anti-rollback floor consistent
		// with the running release.
		reconcileErr := m.reconcileActivationMetadata(in, releaseDir, &result)
		stateErr := m.recordState(in, StateError, nil, &UpdateStateError{Reason: siblingRestartFailedCode, Message: msg})
		cause := errors.Join(err, reconcileErr, stateErr)
		return Result{}, clierror.New(siblingRestartFailedCode, msg).WithCause(cause)
	}
	for _, sr := range siblingResults {
		if sr.Action == "restarted" {
			result.RestartedSiblings = append(result.RestartedSiblings, sr.Unit)
		}
	}

	// 10. Upgrade any already-installed first-party bundles shipped in this release
	//     through the OS-confined clean-env pre-flip hello digest parity gate.
	if err := m.upgradeBundlesAndFinalize(ctx, releaseDir, platRelease, in, &result); err != nil {
		return Result{}, err
	}
	return m.withPrivileged(result, releaseDir, in)
}

func (m *Manager) upgradeBundlesAndFinalize(ctx context.Context, releaseDir string, platRelease PlatformRelease, in transactionInput, result *Result) error {
	if err := m.upgradeEnabledBundles(ctx, releaseDir, platRelease, in); err != nil {
		reconcileErr := m.reconcileActivationMetadata(in, releaseDir, result)
		stateErr := m.recordState(in, StateError, nil, &UpdateStateError{Reason: "SW_UPDATE_BUNDLE_FAILED", Message: err.Error()})
		cause := errors.Join(err, reconcileErr, stateErr)
		var coded *clierror.Error
		if errors.As(err, &coded) {
			return clierror.New(coded.Code, coded.Message).WithCause(cause)
		}
		return clierror.New("SW_UPDATE_BUNDLE_FAILED", err.Error()).WithCause(cause)
	}
	return m.finalizeActivation(in, releaseDir, result)
}

func (m *Manager) reconcileActivationMetadata(in transactionInput, releaseDir string, result *Result) error {
	var errs []error
	if in.manifest.Channel == ChannelLocal {
		lease, err := m.writeDevOverride(in)
		if err != nil {
			errs = append(errs, err)
		} else {
			result.DevOverride = &lease
		}
	} else {
		cleared, err := m.clearDevOverride()
		if err != nil {
			errs = append(errs, err)
		} else {
			result.ClearedDevOverride = cleared
		}
	}
	if err := m.writeHostComponentReceipts(in, releaseDir); err != nil {
		errs = append(errs, err)
	}
	if err := m.advanceAndPersistFloor(in.manifest, in.allowDowngrade); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (m *Manager) finalizeActivation(in transactionInput, releaseDir string, result *Result) error {
	if err := m.reconcileActivationMetadata(in, releaseDir, result); err != nil {
		return err
	}
	if err := m.clearStagedAndUpdateFloor(in.manifest, in.allowDowngrade); err != nil {
		return err
	}
	now := m.clock().Now()
	durationMS := int64(0)
	if !in.txStart.IsZero() {
		durationMS = max(0, now.Sub(in.txStart).Milliseconds())
	}
	if err := AppendUpgradeReceipt(m.HomeDir, UpgradeReceipt{
		SchemaVersion: UpgradeReceiptSchemaVersion,
		Timestamp:     now.UTC().Format(time.RFC3339),
		HostOS:        m.HostOS,
		HostArch:      m.HostArch,
		FromVersion:   versionFromTarget(result.PreviousTarget),
		ToVersion:     in.releaseVersion,
		FromDigest:    in.fromDigest,
		ToDigest:      in.manifestDigest,
		Channel:       in.manifest.Channel,
		DurationMS:    durationMS,
		HealthGateMS:  in.healthGateMS,
		RolledBack:    false,
		Reason:        UpgradeReceiptReasonOK,
	}); err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot append upgrade receipt").WithCause(err)
	}
	return nil
}

func (m *Manager) preflightDaemonStore(ctx context.Context, stagedForged, storePath, fromVersion, toVersion, manifestDigest string, quiet bool) error {
	res, err := m.Runner.Run(ctx, runner.Command{
		Name: stagedForged,
		Args: []string{"--check-store", "--store", storePath},
	})
	if err == nil {
		return nil
	}
	detail := strings.TrimSpace(string(res.Stderr))
	if detail == "" {
		detail = err.Error()
	}
	if strings.Contains(detail, "SW_GENERATION_PINNED") {
		pinnedOps := extractPinnedOperations(detail)
		remedy := m.pinnedStoreHint()
		if !quiet {
			_ = appendUpgradeEvidence(m.HomeDir, UpgradeEvidence{
				SchemaVersion:    EvidenceSchemaVersion,
				Kind:             EvidenceKindPinned,
				Timestamp:        m.clock().Now().UTC().Format(time.RFC3339),
				HostOS:           m.HostOS,
				HostArch:         m.HostArch,
				FromVersion:      fromVersion,
				ToVersion:        toVersion,
				ManifestDigest:   manifestDigest,
				ReasonCode:       "SW_DAEMON_BUILD_PINNED",
				Summary:          fmt.Sprintf("upgrade to %s blocked: operations in flight pin previous daemon generation", toVersion),
				Detail:           detail,
				RollbackTarget:   "",
				RollbackOK:       false,
				PinnedOperations: pinnedOps,
			})
		}
		return clierror.New("SW_DAEMON_BUILD_PINNED", fmt.Sprintf("staged forged cannot resume Operations in flight in %s: %s", storePath, detail)).
			WithHint(remedy).WithCause(err)
	}
	return clierror.New("SW_DAEMON_BUILD_SCHEMA", fmt.Sprintf("staged forged cannot read store %s: %s", storePath, detail)).
		WithHint("Install a build compatible with the store schema; the store is never downgraded.").WithCause(err)
}

func (m *Manager) pinnedStoreHint() string {
	running := "the running build"
	if target, err := filepath.EvalSymlinks(m.binPath("swd")); err == nil {
		running = "the running build, " + target + ","
	} else if target, err := filepath.EvalSymlinks(m.binPath("forged")); err == nil {
		running = "the running build, " + target + ","
	}
	return "Let them finish under " + running + " which stays installed, or abandon them (sw generations; sw operation abandon), then install again. Nothing migrates."
}

func extractPinnedOperations(detail string) []string {
	var ops []string
	seen := make(map[string]struct{})
	for _, field := range strings.Fields(detail) {
		clean := strings.Trim(field, ".,:;()[]{}\"'")
		if strings.HasPrefix(clean, "op_") {
			if _, ok := seen[clean]; !ok {
				seen[clean] = struct{}{}
				ops = append(ops, clean)
			}
		}
	}
	return ops
}

func (m *Manager) currentInstalledVersion() string {
	if target, err := os.Readlink(currentLink(m.installRoot())); err == nil {
		return versionFromTarget(target)
	}
	if target, err := os.Readlink(m.activePath()); err == nil {
		return versionFromTarget(target)
	}
	return m.CurrentVersion
}

func (m *Manager) isDaemonManaged(ctx context.Context) bool {
	if _, err := os.Lstat(m.binPath("swd")); err == nil {
		return true
	}
	if _, err := os.Lstat(m.binPath("forged")); err == nil {
		return true
	}
	if d, err := m.probeDaemon(ctx); err == nil && d != nil {
		return true
	}
	return false
}

func (m *Manager) stagedDaemonBuild(ctx context.Context, stagedForged string) string {
	if m.Runner == nil {
		return ""
	}
	res, err := m.Runner.Run(ctx, runner.Command{Name: stagedForged, Args: []string{"--version"}})
	if err != nil {
		return ""
	}
	var info version.Info
	if json.Unmarshal(res.Stdout, &info) != nil || info.Version == "" {
		return ""
	}
	return version.DaemonBuild(info)
}

func (m *Manager) reconcileAndGiveWay(ctx context.Context, applyDaemon bool, before *DaemonRunning) (bool, error) {
	stopped := false
	if m.ReconcileSupervisor != nil {
		var err error
		stopped, err = m.ReconcileSupervisor(ctx, applyDaemon)
		if err != nil {
			return stopped, err
		}
	}
	if !stopped && before != nil {
		if !before.speaksV8() {
			if err := m.stopDaemon(ctx); err != nil {
				return false, err
			}
			return true, nil
		}
		if err := m.giveWayDaemon(ctx, before.Daemon); err != nil {
			return false, err
		}
	}
	return stopped, nil
}

func (m *Manager) waitForDaemonHealth(ctx context.Context, before *DaemonRunning, expectedBuild string) error {
	clk := m.clock()
	timeout := m.healthGateTimeout()
	poll := m.healthGatePoll()
	start := clk.Now()
	deadline := start.Add(timeout)
	giveWayEnds := start.Add(m.giveWayWait())

	for {
		now, err := m.probeDaemon(ctx)
		if err == nil && now != nil && daemonHealthy(before, now, expectedBuild) {
			return nil
		}
		if err == nil && now != nil && stillGivingWay(before, now) {
			// The old daemon still answers: it is finishing its effects, not failing to
			// start the new one. The new one's time starts once the old one is gone.
			if !clk.Now().Before(giveWayEnds) {
				return clierror.New("SW_UPDATE_HEALTH_GATE_FAILED", fmt.Sprintf("the running forged (epoch %d) was still giving way after %s: an effect it runs, such as an exec, has not finished", before.Epoch, m.giveWayWait()))
			}
			if next := clk.Now().Add(timeout); next.After(deadline) {
				deadline = next
			}
		}
		if !clk.Now().Before(deadline) {
			if err != nil {
				return clierror.New("SW_UPDATE_HEALTH_GATE_FAILED", fmt.Sprintf("updated forged failed health gate within %s", timeout)).WithCause(err)
			}
			return clierror.New("SW_UPDATE_HEALTH_GATE_FAILED", fmt.Sprintf("updated forged did not report healthy within %s", timeout))
		}
		select {
		case <-ctx.Done():
			return clierror.New("SW_UPDATE_HEALTH_GATE_FAILED", "health gate cancelled while waiting for updated forged").WithCause(ctx.Err())
		case <-clk.After(poll):
		}
	}
}

// stillGivingWay reports whether the answer came from the daemon that ran before the update,
// at the same epoch: it has not exited yet.
func stillGivingWay(before, now *DaemonRunning) bool {
	return before != nil && now.Daemon == before.Daemon && now.Epoch == before.Epoch
}

func (m *Manager) giveWayWait() time.Duration {
	if m.GiveWayWait > 0 {
		return m.GiveWayWait
	}
	return DefaultGiveWayWait
}

func daemonHealthy(before, now *DaemonRunning, expectedBuild string) bool {
	if expectedBuild != "" && now.Build != "" && now.Build != expectedBuild {
		return false
	}
	return now.succeeds(before)
}

func (m *Manager) autoRollback(ctx context.Context, snap linkSnapshot, stagedReleaseDir, fromVersion string, in transactionInput, failedBuild string, beforeDaemon *DaemonRunning, _ bool, cause error) (Result, error) {
	toVersion := in.manifest.Version
	manifestDigest := in.manifestDigest
	_ = m.stopDaemon(ctx)
	restoreErr := m.restoreSnapshot(snap, stagedReleaseDir)
	startErr := m.startPreviousDaemon(ctx)

	rollbackTarget := snap.prevCurrentTarget
	if rollbackTarget == "" {
		rollbackTarget = snap.prevForgeTarget
	}

	rollbackOK := restoreErr == nil && startErr == nil
	if rollbackOK && beforeDaemon != nil {
		// Probe once (or briefly via clock) to confirm previous daemon answers again.
		prevNow, probeErr := m.probeDaemon(ctx)
		if probeErr != nil || prevNow == nil || (failedBuild != "" && prevNow.Build == failedBuild && prevNow.Build != beforeDaemon.Build) {
			rollbackOK = false
		}
	}

	now := m.clock().Now()
	detail := errors.Join(cause, restoreErr, startErr).Error()
	_ = appendUpgradeEvidence(m.HomeDir, UpgradeEvidence{
		SchemaVersion:  EvidenceSchemaVersion,
		Kind:           EvidenceKindRolled,
		Timestamp:      now.UTC().Format(time.RFC3339),
		HostOS:         m.HostOS,
		HostArch:       m.HostArch,
		FromVersion:    fromVersion,
		ToVersion:      toVersion,
		ManifestDigest: manifestDigest,
		ReasonCode:     UpgradeReceiptReasonHealthGateFailed,
		Summary:        fmt.Sprintf("rolled back %s to %s after health gate failure", toVersion, fromVersion),
		Detail:         detail,
		RollbackTarget: rollbackTarget,
		RollbackOK:     rollbackOK,
	})
	durationMS := int64(0)
	if !in.txStart.IsZero() {
		durationMS = max(0, now.Sub(in.txStart).Milliseconds())
	}
	receiptErr := AppendUpgradeReceipt(m.HomeDir, UpgradeReceipt{
		SchemaVersion: UpgradeReceiptSchemaVersion,
		Timestamp:     now.UTC().Format(time.RFC3339),
		HostOS:        m.HostOS,
		HostArch:      m.HostArch,
		FromVersion:   fromVersion,
		ToVersion:     toVersion,
		FromDigest:    in.fromDigest,
		ToDigest:      manifestDigest,
		Channel:       in.manifest.Channel,
		DurationMS:    durationMS,
		HealthGateMS:  in.healthGateMS,
		RolledBack:    true,
		Reason:        UpgradeReceiptReasonHealthGateFailed,
		Detail:        detail,
		RollbackOK:    &rollbackOK,
	})
	stateErr := m.recordState(transactionInput{releaseVersion: toVersion, manifestDigest: manifestDigest}, StateRolledBack, nil, &UpdateStateError{
		Reason: UpgradeReceiptReasonHealthGateFailed, Message: fmt.Sprintf("rolled back %s to %s", toVersion, fromVersion),
	})
	combined := errors.Join(cause, restoreErr, startErr, receiptErr, stateErr)
	var coded *clierror.Error
	if errors.As(cause, &coded) && coded.Code == UpgradeReceiptReasonHealthGateFailed {
		return Result{}, clierror.New(UpgradeReceiptReasonHealthGateFailed, coded.Message).WithCause(combined)
	}
	return Result{}, clierror.New(UpgradeReceiptReasonHealthGateFailed, "host upgrade failed during daemon transition and rolled back").WithCause(combined)
}

func (m *Manager) probeDaemon(ctx context.Context) (*DaemonRunning, error) {
	socket := m.socketPath()
	if m.ProbeDaemon != nil {
		return m.ProbeDaemon(ctx, socket)
	}
	return defaultProbeDaemon(ctx, socket)
}

func (m *Manager) giveWayDaemon(ctx context.Context, daemonID string) error {
	socket := m.socketPath()
	if m.GiveWayDaemon != nil {
		return m.GiveWayDaemon(ctx, socket, daemonID)
	}
	return defaultGiveWayDaemon(ctx, socket, daemonID)
}

func (m *Manager) stopDaemon(ctx context.Context) error {
	if m.StopDaemon != nil {
		return m.StopDaemon(ctx)
	}
	if m.Runner == nil {
		return nil
	}
	switch m.HostOS {
	case "linux":
		_, err := m.Runner.Run(ctx, runner.Command{Name: "systemctl", Args: []string{"--user", "stop", daemonSystemdUnit}})
		return err
	case "darwin":
		target := fmt.Sprintf("gui/%d/%s", os.Getuid(), daemonLaunchdLabel)
		_, err := m.Runner.Run(ctx, runner.Command{Name: "launchctl", Args: []string{"kill", "TERM", target}})
		return err
	default:
		return nil
	}
}

func (m *Manager) startPreviousDaemon(ctx context.Context) error {
	if m.StartPreviousDaemon != nil {
		return m.StartPreviousDaemon(ctx)
	}
	if m.Runner == nil {
		return nil
	}
	switch m.HostOS {
	case "linux":
		_, err := m.Runner.Run(ctx, runner.Command{Name: "systemctl", Args: []string{"--user", "start", daemonSystemdUnit}})
		return err
	case "darwin":
		target := fmt.Sprintf("gui/%d/%s", os.Getuid(), daemonLaunchdLabel)
		_, err := m.Runner.Run(ctx, runner.Command{Name: "launchctl", Args: []string{"kickstart", "-k", target}})
		return err
	default:
		return nil
	}
}

func newUnixHTTPClient(socket string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
		},
	}
}

func defaultProbeDaemon(ctx context.Context, socket string) (*DaemonRunning, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://forged/v1/daemon", http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set(daemonAPIHeader, "1")
	resp, err := newUnixHTTPClient(socket).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("daemon returned HTTP %d", resp.StatusCode)
	}
	var view struct {
		Cursor    string             `json:"cursor"`
		Arguments map[string]string  `json:"arguments"`
		Rows      []kernel.LatestRow `json:"rows"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&view); err != nil {
		return nil, err
	}
	out := &DaemonRunning{Daemon: view.Arguments["daemon"], Serving: parseCursorEpoch(view.Cursor)}
	for _, latest := range view.Rows {
		var row kernel.DaemonRow
		if json.Unmarshal(latest.Current, &row) == nil {
			out.Daemon, out.Build, out.Epoch, out.API = row.Daemon, row.Build, row.Epoch, row.API
		}
	}
	if out.Daemon == "" {
		return nil, errors.New("daemon view reported no daemon")
	}
	return out, nil
}

func defaultGiveWayDaemon(ctx context.Context, socket, daemonID string) error {
	arguments := map[string]string{"daemon": daemonID}
	schema, _ := kernel.KernelSchema(kernel.CapabilityGiveWay)
	payload, err := kernel.DigestOf(arguments)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"contract_version": daemonAPIContractV8,
		"capability":       kernel.CapabilityGiveWay,
		"key":              "update-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		"arguments":        arguments,
		"authority":        daemonID,
		"payload_digest":   payload,
		"schema":           schema,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://forged/v1/operations/"+daemonID+"/intents", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set(daemonAPIHeader, "1")
	req.Header.Set("Content-Type", "application/json")
	resp, err := newUnixHTTPClient(socket).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted {
		return nil
	}
	var errResp struct {
		Error struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.NewDecoder(resp.Body).Decode(&errResp) == nil && errResp.Error.Reason == "SW_DAEMON_GIVING_WAY" {
		return nil
	}
	return fmt.Errorf("daemon refused give-way (%d): %s", resp.StatusCode, errResp.Error.Message)
}

func parseCursorEpoch(cursor string) int64 {
	parts := strings.Split(cursor, ":")
	if len(parts) != 3 {
		return 0
	}
	epoch, _ := strconv.ParseInt(parts[1], 10, 64)
	return epoch
}
