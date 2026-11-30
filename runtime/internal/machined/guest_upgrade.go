package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

const (
	// DefaultGuestUpgradeHealthTimeout is the default post-swap ping verification window.
	DefaultGuestUpgradeHealthTimeout = 5 * time.Second
	// DefaultGuestUpgradePollInterval is the default delay between post-swap ping probes.
	DefaultGuestUpgradePollInterval = 50 * time.Millisecond
	// DefaultGuestUpgradeCommitGrace extends the guest rollback watchdog past HealthTimeout.
	DefaultGuestUpgradeCommitGrace = 2 * time.Second
	// DefaultGuestAgentInstallPath is the guest rootfs path of sw-guestd.
	DefaultGuestAgentInstallPath = "/usr/local/libexec/sw-guestd"
	// DefaultGuestAgentServiceUnit is the systemd unit managing sw-guestd inside the guest.
	DefaultGuestAgentServiceUnit = "sw-guestd.service"
	// DefaultGuestCommitMarkerPath is touched inside the guest once post-swap ping succeeds.
	DefaultGuestCommitMarkerPath = "/run/sw-guestd.upgrade.commit"

	maxGuestAgentBinaryBytes = 128 << 20
)

// GuestUpgradeRequest configures a live sw-guestd hot-swap over guest control.
type GuestUpgradeRequest struct {
	BinaryPath       string                    `json:"binary_path,omitempty"`
	ManifestJSON     json.RawMessage           `json:"manifest_json,omitempty"`
	ManifestPath     string                    `json:"manifest_path,omitempty"`
	SignaturePEM     string                    `json:"signature_pem,omitempty"`
	SignaturePath    string                    `json:"signature_path,omitempty"`
	Platform         string                    `json:"platform,omitempty"`
	TargetVersion    string                    `json:"target_version,omitempty"`
	ExpectedAttempt  string                    `json:"expected_attempt_id,omitempty"`
	DryRun           bool                      `json:"dry_run,omitempty"`
	HealthTimeoutMS  int64                     `json:"health_timeout_ms,omitempty"`
	PollIntervalMS   int64                     `json:"poll_interval_ms,omitempty"`
	CommitDeadlineMS int64                     `json:"commit_deadline_ms,omitempty"`
	EvidenceHome     string                    `json:"evidence_home,omitempty"`
	SignersPath      string                    `json:"signers_path,omitempty"`
	TrustRoots       *updater.TrustRootsConfig `json:"trust_roots,omitempty"`
}

// GuestUpgradeResult reports the outcome of a live sw-guestd hot-swap.
type GuestUpgradeResult struct {
	MachineID      string `json:"machine_id"`
	Upgraded       bool   `json:"upgraded"`
	RolledBack     bool   `json:"rolled_back,omitempty"`
	DryRun         bool   `json:"dry_run,omitempty"`
	BootID         string `json:"boot_id"`
	FromVersion    string `json:"from_version"`
	ToVersion      string `json:"to_version"`
	BinarySHA256   string `json:"binary_sha256,omitempty"`
	ManifestDigest string `json:"manifest_digest,omitempty"`
	Signer         string `json:"signer,omitempty"`
	Reason         string `json:"reason"`
}

// GuestUpgradeOptions configures transport, clock, guest paths, and evidence output for UpgradeGuestAgent.
type GuestUpgradeOptions struct {
	MachineID             string
	OpenControl           func(ctx context.Context) (net.Conn, error)
	Clock                 updater.Clock
	HealthTimeout         time.Duration
	PollInterval          time.Duration
	CommitDeadline        time.Duration
	RollbackVerifyTimeout time.Duration
	EvidenceHome          string
	AgentPath             string
	PreviousPath          string
	CommitMarkerPath      string
	WatchdogPIDFile       string
	RestartCommand        string
	User                  string
}

type realUpgradeClock struct{}

func (realUpgradeClock) Now() time.Time                         { return time.Now() }
func (realUpgradeClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

type verifiedGuestArtifact struct {
	binaryBytes    []byte
	binarySHA256   string
	platform       string
	manifestDigest string
	signer         string
	targetVersion  string
}

const guestSwapScript = `set -eu
umask 077
agent="$SOMEWHERE_AGENT_PATH"
prev="$SOMEWHERE_PREV_PATH"
commit="$SOMEWHERE_COMMIT_PATH"
dir=$(dirname "$agent")
rm -f "$commit"
staged=$(mktemp "$dir/.sw-guestd.staged.XXXXXX")
trap 'rm -f "$staged"' EXIT
cat > "$staged"
actual_bytes=$(wc -c < "$staged" | tr -d '[:space:]')
if [ "$actual_bytes" != "$SOMEWHERE_EXPECTED_SIZE" ]; then
  echo "staged guest agent size mismatch: got $actual_bytes want $SOMEWHERE_EXPECTED_SIZE" >&2
  exit 1
fi
chmod 0755 "$staged"
if [ -f "$agent" ]; then
  prev_tmp=$(mktemp "$dir/.sw-guestd.prev.XXXXXX")
  cp -p "$agent" "$prev_tmp"
  chmod 0755 "$prev_tmp"
  mv -f "$prev_tmp" "$prev"
fi
mv -f "$staged" "$agent"
trap - EXIT
setsid /bin/sh -c '
  if [ -n "${SOMEWHERE_WATCHDOG_PIDFILE:-}" ]; then printf "%s\n" "$$" > "$SOMEWHERE_WATCHDOG_PIDFILE"; fi
  i=0
  while [ "$i" -lt "$SOMEWHERE_WATCHDOG_TICKS" ]; do
    if [ -f "$SOMEWHERE_COMMIT_PATH" ]; then exit 0; fi
    sleep "$SOMEWHERE_WATCHDOG_STEP"
    i=$((i + 1))
  done
  if [ -f "$SOMEWHERE_COMMIT_PATH" ]; then exit 0; fi
  if [ -f "$SOMEWHERE_PREV_PATH" ]; then
    dir=$(dirname "$SOMEWHERE_AGENT_PATH")
    r=$(mktemp "$dir/.sw-guestd.restore.XXXXXX")
    cp -p "$SOMEWHERE_PREV_PATH" "$r"
    chmod 0755 "$r"
    mv -f "$r" "$SOMEWHERE_AGENT_PATH"
    eval "$SOMEWHERE_RESTART_CMD" >/dev/null 2>&1 || true
  fi
' </dev/null >/dev/null 2>&1 &
setsid /bin/sh -c 'eval "$SOMEWHERE_RESTART_CMD"' </dev/null >/dev/null 2>&1 &
`

const guestCommitScript = `set -eu
umask 077
: > "$SOMEWHERE_COMMIT_PATH"
`

const guestRestoreScript = `set -eu
umask 077
agent="$SOMEWHERE_AGENT_PATH"
prev="$SOMEWHERE_PREV_PATH"
test -f "$prev" || { echo "no previous guest agent to restore" >&2; exit 1; }
dir=$(dirname "$agent")
r=$(mktemp "$dir/.sw-guestd.restore.XXXXXX")
trap 'rm -f "$r"' EXIT
cp -p "$prev" "$r"
chmod 0755 "$r"
mv -f "$r" "$agent"
trap - EXIT
setsid /bin/sh -c 'eval "$SOMEWHERE_RESTART_CMD"' </dev/null >/dev/null 2>&1 &
`

// UpgradeGuestAgent verifies a signed release manifest or explicit sw-guestd ELF64
// binary, hot-swaps the guest agent over live guest control with a commit-deadline
// rollback watchdog, verifies post-swap ping preserving boot_id, and emits a
// guest.upgrade.rolled_back evidence packet on automatic rollback.
func UpgradeGuestAgent(ctx context.Context, req GuestUpgradeRequest, opts GuestUpgradeOptions) (GuestUpgradeResult, error) {
	if opts.OpenControl == nil {
		return GuestUpgradeResult{}, clierror.New("SW_GUEST_UPGRADE_INVALID", "guest upgrade requires an active guest control transport")
	}
	clk := opts.Clock
	if clk == nil {
		clk = realUpgradeClock{}
	}
	evidenceHome := opts.EvidenceHome
	if evidenceHome == "" {
		evidenceHome = req.EvidenceHome
	}
	artifact, err := verifyGuestUpgradeArtifact(req, evidenceHome, clk)
	if err != nil {
		return GuestUpgradeResult{}, err
	}

	preReady, err := pingGuestControl(ctx, opts.OpenControl, "")
	if err != nil {
		return GuestUpgradeResult{}, clierror.New("SW_GUEST_UPGRADE_UNREACHABLE", "cannot reach running guest agent before upgrade").WithCause(err)
	}
	preBootID := preReady.BootID
	fromVersion := preReady.Version
	targetVersion := artifact.targetVersion

	base := GuestUpgradeResult{
		MachineID:      opts.MachineID,
		BootID:         preBootID,
		FromVersion:    fromVersion,
		ToVersion:      targetVersion,
		BinarySHA256:   artifact.binarySHA256,
		ManifestDigest: artifact.manifestDigest,
		Signer:         artifact.signer,
	}
	if req.DryRun {
		base.DryRun = true
		if targetVersion != "" && targetVersion == fromVersion {
			base.Reason = fmt.Sprintf("guest agent is already running %s", fromVersion)
		} else {
			base.Reason = fmt.Sprintf("guest agent upgrade from %s to %s verified (dry run)", fromVersion, targetVersion)
		}
		return base, nil
	}
	if targetVersion != "" && fromVersion == targetVersion {
		base.Reason = fmt.Sprintf("guest agent is already running %s", fromVersion)
		return base, nil
	}

	healthTimeout := resolveDuration(opts.HealthTimeout, req.HealthTimeoutMS, DefaultGuestUpgradeHealthTimeout)
	pollInterval := resolveDuration(opts.PollInterval, req.PollIntervalMS, DefaultGuestUpgradePollInterval)
	commitDeadline := resolveDuration(opts.CommitDeadline, req.CommitDeadlineMS, healthTimeout+DefaultGuestUpgradeCommitGrace)
	rollbackVerifyTimeout := opts.RollbackVerifyTimeout
	if rollbackVerifyTimeout <= 0 {
		rollbackVerifyTimeout = max(commitDeadline+3*time.Second, DefaultGuestUpgradeHealthTimeout)
	}

	agentPath := opts.AgentPath
	if agentPath == "" {
		agentPath = DefaultGuestAgentInstallPath
	}
	prevPath := opts.PreviousPath
	if prevPath == "" {
		prevPath = agentPath + ".previous"
	}
	commitPath := opts.CommitMarkerPath
	if commitPath == "" {
		commitPath = DefaultGuestCommitMarkerPath
	}
	restartCmd := opts.RestartCommand
	if restartCmd == "" {
		restartCmd = "systemctl restart --no-block " + DefaultGuestAgentServiceUnit
	}
	user := opts.User
	if user == "" {
		user = "root"
	}

	ticks, stepStr := watchdogSchedule(commitDeadline)
	swapEnv := map[string]string{
		"SOMEWHERE_AGENT_PATH":     agentPath,
		"SOMEWHERE_PREV_PATH":      prevPath,
		"SOMEWHERE_COMMIT_PATH":    commitPath,
		"SOMEWHERE_RESTART_CMD":    restartCmd,
		"SOMEWHERE_EXPECTED_SIZE":  strconv.Itoa(len(artifact.binaryBytes)),
		"SOMEWHERE_WATCHDOG_TICKS": strconv.Itoa(ticks),
		"SOMEWHERE_WATCHDOG_STEP":  stepStr,
	}
	if opts.WatchdogPIDFile != "" {
		swapEnv["SOMEWHERE_WATCHDOG_PIDFILE"] = opts.WatchdogPIDFile
	}

	swapRes, swapStderr, swapErr := execGuestControl(ctx, opts.OpenControl, guestcontrol.Request{
		ExpectedBootID: preBootID,
		Method:         "exec",
		User:           user,
		Argv:           []string{"/bin/sh", "-c", guestSwapScript},
		Environment:    swapEnv,
	}, bytes.NewReader(artifact.binaryBytes))
	if swapErr == nil && swapRes.ExitCode != 0 {
		detail := strings.TrimSpace(swapStderr)
		if detail == "" {
			detail = fmt.Sprintf("guest swap exited with status %d", swapRes.ExitCode)
		}
		return base, clierror.New("SW_GUEST_UPGRADE_STAGE_FAILED", detail)
	}

	// Poll ping until the new guest agent answers with the preserved boot_id.
	postReady, healthErr := waitForGuestPing(ctx, opts.OpenControl, clk, healthTimeout, pollInterval, preBootID, func(r guestcontrol.Ready) bool {
		if r.BootID != preBootID {
			return false
		}
		if targetVersion != "" {
			return r.Version == targetVersion
		}
		return r.Version != "" && r.Version != fromVersion
	})
	if healthErr == nil {
		// Commit the swap so the guest rollback watchdog exits cleanly.
		_, _, _ = execGuestControl(ctx, opts.OpenControl, guestcontrol.Request{
			ExpectedBootID: preBootID,
			Method:         "exec",
			User:           user,
			Argv:           []string{"/bin/sh", "-c", guestCommitScript},
			Environment:    map[string]string{"SOMEWHERE_COMMIT_PATH": commitPath},
		}, nil)
		base.Upgraded = true
		base.ToVersion = postReady.Version
		base.Reason = fmt.Sprintf("guest agent hot-swapped from %s to %s with boot_id %s preserved", fromVersion, postReady.Version, preBootID)
		return base, nil
	}

	// Post-swap ping failed: wait for the commit-deadline watchdog to restore vN
	// (actively requesting restore if a wrong-version agent is still answering),
	// emit guest.upgrade.rolled_back evidence, and return the failure.
	rollbackOK, restoreErr := awaitGuestRollback(ctx, opts.OpenControl, clk, rollbackVerifyTimeout, pollInterval, preBootID, fromVersion, user, agentPath, prevPath, restartCmd)
	cause := healthErr
	if swapErr != nil {
		cause = errors.Join(swapErr, healthErr)
	}
	if restoreErr != nil {
		cause = errors.Join(cause, restoreErr)
	}
	rollbackTarget := fromVersion
	if rollbackTarget == "" {
		rollbackTarget = prevPath
	}
	summary := fmt.Sprintf("rolled back guest agent %s to %s after post-swap ping failure", targetVersion, fromVersion)
	if !rollbackOK {
		summary = fmt.Sprintf("guest agent upgrade to %s failed and rollback to %s could not be verified", targetVersion, fromVersion)
	}
	_ = updater.AppendUpgradeEvidence(evidenceHome, updater.UpgradeEvidence{
		SchemaVersion:  updater.EvidenceSchemaVersion,
		Kind:           updater.EvidenceKindGuestRolled,
		Timestamp:      clk.Now().UTC().Format(time.RFC3339),
		HostOS:         runtime.GOOS,
		HostArch:       runtime.GOARCH,
		FromVersion:    fromVersion,
		ToVersion:      targetVersion,
		ManifestDigest: artifact.manifestDigest,
		ReasonCode:     "SW_GUEST_UPGRADE_HEALTH_FAILED",
		Summary:        summary,
		Detail:         cause.Error(),
		RollbackTarget: rollbackTarget,
		RollbackOK:     rollbackOK,
		Target:         opts.MachineID,
		BootID:         preBootID,
	})
	base.RolledBack = true
	base.Reason = summary
	return base, clierror.New("SW_GUEST_UPGRADE_HEALTH_FAILED", summary).WithCause(cause)
}

func verifyGuestUpgradeArtifact(req GuestUpgradeRequest, evidenceHome string, clk updater.Clock) (verifiedGuestArtifact, error) {
	if strings.TrimSpace(req.BinaryPath) == "" {
		return verifiedGuestArtifact{}, clierror.New("SW_GUEST_UPGRADE_INVALID", "guest upgrade requires binary_path")
	}
	cleanPath := filepath.Clean(req.BinaryPath)
	info, err := os.Stat(cleanPath)
	if err != nil {
		return verifiedGuestArtifact{}, clierror.New("SW_GUEST_UPGRADE_BINARY_MISSING", fmt.Sprintf("cannot inspect guest agent binary %s", cleanPath)).WithCause(err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxGuestAgentBinaryBytes {
		return verifiedGuestArtifact{}, clierror.New("SW_GUEST_UPGRADE_BINARY_INVALID", fmt.Sprintf("guest agent binary %s has invalid file mode or size", cleanPath))
	}
	if err := version.VerifyGuestAgentFile(cleanPath); err != nil {
		return verifiedGuestArtifact{}, clierror.New("SW_AGENT_IDENTITY_MISMATCH", "artifact is not a valid static Linux ELF64 sw-guestd binary").WithCause(err)
	}
	detectedPlatform, err := guestELFPlatform(cleanPath)
	if err != nil {
		return verifiedGuestArtifact{}, err
	}
	platform := req.Platform
	if platform == "" {
		platform = detectedPlatform
	} else if platform != detectedPlatform {
		return verifiedGuestArtifact{}, clierror.New("SW_UPDATE_BINARY_MISMATCH", fmt.Sprintf("guest agent binary architecture %s does not match requested platform %s", detectedPlatform, platform))
	}

	binaryBytes, err := os.ReadFile(cleanPath) // #nosec G304 -- caller-verified local release artifact path.
	if err != nil {
		return verifiedGuestArtifact{}, clierror.New("SW_GUEST_UPGRADE_BINARY_INVALID", fmt.Sprintf("cannot read guest agent binary %s", cleanPath)).WithCause(err)
	}
	sum := sha256.Sum256(binaryBytes)
	actualSHA := hex.EncodeToString(sum[:])

	out := verifiedGuestArtifact{
		binaryBytes:   binaryBytes,
		binarySHA256:  actualSHA,
		platform:      platform,
		targetVersion: req.TargetVersion,
	}

	hasManifest := len(req.ManifestJSON) > 0 || req.ManifestPath != "" || req.SignaturePEM != "" || req.SignaturePath != ""
	if !hasManifest {
		return out, nil
	}
	manifestRaw, err := loadOptionalPayload(req.ManifestJSON, req.ManifestPath, "SW_UPDATE_MANIFEST_MISSING", "release manifest")
	if err != nil {
		return verifiedGuestArtifact{}, err
	}
	sigRaw, err := loadOptionalPayload([]byte(req.SignaturePEM), req.SignaturePath, "SW_UPDATE_SIGNATURE_MISSING", "release manifest signature")
	if err != nil {
		return verifiedGuestArtifact{}, err
	}
	verified, err := updater.VerifySignedManifest(manifestRaw, sigRaw, updater.VerifyManifestOptions{
		HomeDir:     evidenceHome,
		SignersPath: req.SignersPath,
		TrustRoots:  req.TrustRoots,
		Clock:       clk,
	})
	if err != nil {
		return verifiedGuestArtifact{}, err
	}
	plat, ok := verified.Manifest.Platforms[platform]
	if !ok {
		return verifiedGuestArtifact{}, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("release manifest does not contain platform %s", platform))
	}
	comp, ok := plat.Components["sw-guestd"]
	if !ok {
		comp, ok = plat.Components["sw-guestd"]
	}
	if !ok {
		return verifiedGuestArtifact{}, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("release manifest platform %s does not contain sw-guestd", platform))
	}
	if comp.BinarySHA256 != actualSHA {
		return verifiedGuestArtifact{}, clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("sw-guestd binary SHA-256 %s does not match signed manifest %s", actualSHA, comp.BinarySHA256))
	}
	if comp.Size > 0 && comp.Size != int64(len(binaryBytes)) {
		return verifiedGuestArtifact{}, clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("sw-guestd binary size %d does not match signed manifest %d", len(binaryBytes), comp.Size))
	}
	out.manifestDigest = verified.Digest
	out.signer = verified.SignerPrincipal
	if out.targetVersion == "" {
		out.targetVersion = verified.Manifest.Version
	}
	return out, nil
}

func guestELFPlatform(path string) (string, error) {
	f, err := elf.Open(path)
	if err != nil {
		return "", clierror.New("SW_UPDATE_BINARY_INVALID", "cannot read ELF guest agent header").WithCause(err)
	}
	defer func() { _ = f.Close() }()
	switch f.Machine {
	case elf.EM_X86_64:
		return "linux-amd64", nil
	case elf.EM_AARCH64:
		return "linux-arm64", nil
	default:
		return "", clierror.New("SW_AGENT_PLATFORM_UNSUPPORTED", fmt.Sprintf("unsupported guest agent ELF architecture %v", f.Machine))
	}
}

func loadOptionalPayload(inline []byte, filePath, missingCode, label string) ([]byte, error) {
	if len(bytes.TrimSpace(inline)) > 0 {
		return inline, nil
	}
	if strings.TrimSpace(filePath) == "" {
		return nil, clierror.New(missingCode, label+" is missing")
	}
	data, err := os.ReadFile(filepath.Clean(filePath)) // #nosec G304 -- caller-supplied manifest or signature path.
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, clierror.New(missingCode, fmt.Sprintf("missing %s at %s", label, filePath)).WithCause(err)
		}
		return nil, clierror.New(missingCode, fmt.Sprintf("cannot read %s at %s", label, filePath)).WithCause(err)
	}
	return data, nil
}

func pingGuestControl(ctx context.Context, open func(context.Context) (net.Conn, error), expectedBootID string) (guestcontrol.Ready, error) {
	conn, err := open(ctx)
	if err != nil {
		return guestcontrol.Ready{}, err
	}
	res, err := guestcontrol.Execute(ctx, conn, guestcontrol.Request{
		ExpectedBootID: expectedBootID,
		Method:         "ping",
	}, guestcontrol.Streams{})
	if err != nil {
		return guestcontrol.Ready{}, err
	}
	return res.Ready, nil
}

func execGuestControl(ctx context.Context, open func(context.Context) (net.Conn, error), req guestcontrol.Request, input *bytes.Reader) (guestcontrol.Result, string, error) {
	conn, err := open(ctx)
	if err != nil {
		return guestcontrol.Result{}, "", err
	}
	var stdout, stderr bytes.Buffer
	streams := guestcontrol.Streams{Output: &stdout, Error: &stderr}
	if input != nil {
		streams.Input = input
	}
	res, err := guestcontrol.Execute(ctx, conn, req, streams)
	return res, stderr.String(), err
}

func waitForGuestPing(
	ctx context.Context,
	open func(context.Context) (net.Conn, error),
	clk updater.Clock,
	timeout, poll time.Duration,
	expectedBootID string,
	accept func(guestcontrol.Ready) bool,
) (guestcontrol.Ready, error) {
	deadline := clk.Now().Add(timeout)
	var lastErr error
	var lastReady guestcontrol.Ready
	for {
		ready, err := pingGuestControl(ctx, open, "")
		if err == nil {
			lastReady = ready
			if expectedBootID != "" && ready.BootID != expectedBootID {
				return ready, fmt.Errorf("guest boot_id changed during hot-swap: before=%s after=%s", expectedBootID, ready.BootID)
			}
			if accept(ready) {
				return ready, nil
			}
			lastErr = fmt.Errorf("guest agent answered version %q (waiting for target)", ready.Version)
		} else {
			lastErr = err
		}
		if !clk.Now().Before(deadline) {
			if lastErr != nil {
				return lastReady, fmt.Errorf("guest agent health ping failed within %s: %w", timeout, lastErr)
			}
			return lastReady, fmt.Errorf("guest agent did not become healthy within %s", timeout)
		}
		select {
		case <-ctx.Done():
			return lastReady, fmt.Errorf("guest agent health ping cancelled: %w", ctx.Err())
		case <-clk.After(poll):
		}
	}
}

func awaitGuestRollback(
	ctx context.Context,
	open func(context.Context) (net.Conn, error),
	clk updater.Clock,
	timeout, poll time.Duration,
	expectedBootID, fromVersion, user, agentPath, prevPath, restartCmd string,
) (bool, error) {
	deadline := clk.Now().Add(timeout)
	activeRestoreTried := false
	var lastErr error
	for {
		ready, err := pingGuestControl(ctx, open, "")
		if err == nil {
			if ready.BootID == expectedBootID && (fromVersion == "" || ready.Version == fromVersion) {
				return true, nil
			}
			if ready.BootID == expectedBootID && !activeRestoreTried {
				activeRestoreTried = true
				_, _, _ = execGuestControl(ctx, open, guestcontrol.Request{
					ExpectedBootID: expectedBootID,
					Method:         "exec",
					User:           user,
					Argv:           []string{"/bin/sh", "-c", guestRestoreScript},
					Environment: map[string]string{
						"SOMEWHERE_AGENT_PATH":  agentPath,
						"SOMEWHERE_PREV_PATH":   prevPath,
						"SOMEWHERE_RESTART_CMD": restartCmd,
					},
				}, nil)
			}
			lastErr = fmt.Errorf("guest agent answered boot_id=%q version=%q (want boot_id=%q version=%q)", ready.BootID, ready.Version, expectedBootID, fromVersion)
		} else {
			lastErr = err
		}
		if !clk.Now().Before(deadline) {
			if lastErr != nil {
				return false, fmt.Errorf("guest rollback verification failed within %s: %w", timeout, lastErr)
			}
			return false, fmt.Errorf("guest rollback verification timed out after %s", timeout)
		}
		select {
		case <-ctx.Done():
			return false, fmt.Errorf("guest rollback verification cancelled: %w", ctx.Err())
		case <-clk.After(poll):
		}
	}
}

func resolveDuration(explicit time.Duration, ms int64, fallback time.Duration) time.Duration {
	if explicit > 0 {
		return explicit
	}
	if ms > 0 {
		return time.Duration(ms) * time.Millisecond
	}
	return fallback
}

func watchdogSchedule(deadline time.Duration) (int, string) {
	if deadline <= 0 {
		deadline = DefaultGuestUpgradeHealthTimeout + DefaultGuestUpgradeCommitGrace
	}
	step := 250 * time.Millisecond
	if deadline < time.Second {
		step = 20 * time.Millisecond
	}
	ticks := int((deadline + step - 1) / step)
	if ticks < 1 {
		ticks = 1
	}
	return ticks, fmt.Sprintf("%.3f", step.Seconds())
}

// UpgradeGuestAgent requests a live sw-guestd hot-swap for machine id through forged-machined.
func (c *Client) UpgradeGuestAgent(ctx context.Context, id string, req GuestUpgradeRequest) (GuestUpgradeResult, error) {
	if !importIDPattern.MatchString(id) {
		return GuestUpgradeResult{}, ErrMachineNotFound
	}
	var result GuestUpgradeResult
	err := c.request(ctx, http.MethodPost, "/v1/machines/"+id+"/guest-upgrade", req, &result)
	return result, err
}
