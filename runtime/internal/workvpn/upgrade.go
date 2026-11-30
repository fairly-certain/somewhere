package workvpn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

const (
	// DefaultGatewayHealthTimeout is the default post-swap /v1/health verification window.
	DefaultGatewayHealthTimeout = 10 * time.Second
	// DefaultGatewayHealthPoll is the default delay between /v1/health probes.
	DefaultGatewayHealthPoll = 100 * time.Millisecond
	// DefaultGatewayDaemonPath is the installed path of sw-vpnd on the cloud gateway.
	DefaultGatewayDaemonPath = "/usr/local/sbin/sw-vpnd"
	// DefaultGatewayPreviousPath is the previous sw-vpnd binary kept for rollback.
	DefaultGatewayPreviousPath = "/usr/local/sbin/sw-vpnd.previous"
	// DefaultGatewayPlatform is the target platform key for the cloud gateway daemon.
	DefaultGatewayPlatform = "linux-amd64"

	maxGatewayDaemonBinaryBytes = 128 << 20
)

// GatewayUpgradeOptions configures UpgradeGateway.
type GatewayUpgradeOptions struct {
	Target        string
	BinaryPath    string
	ManifestJSON  []byte
	ManifestPath  string
	SignaturePEM  []byte
	SignaturePath string
	Platform      string
	SignersPath   string
	TrustRoots    *updater.TrustRootsConfig
	EvidenceHome  string
	Runner        runner.Runner
	HealthCheck   func(ctx context.Context) (Health, error)
	HealthSocket  string
	Clock         updater.Clock
	HealthTimeout time.Duration
	HealthPoll    time.Duration
	DryRun        bool
	Force         bool
}

// GatewayRollbackOptions configures RollbackGateway.
type GatewayRollbackOptions struct {
	Target         string
	Runner         runner.Runner
	HealthCheck    func(ctx context.Context) (Health, error)
	HealthSocket   string
	Clock          updater.Clock
	HealthTimeout  time.Duration
	HealthPoll     time.Duration
	EvidenceHome   string
	FromVersion    string
	ToVersion      string
	ManifestDigest string
	ReasonCode     string
	Cause          error
}

// GatewayUpgradeResult reports the outcome of UpgradeGateway or RollbackGateway.
type GatewayUpgradeResult struct {
	Target         string  `json:"target"`
	Upgraded       bool    `json:"upgraded"`
	RolledBack     bool    `json:"rolled_back,omitempty"`
	DryRun         bool    `json:"dry_run,omitempty"`
	FromVersion    string  `json:"from_version,omitempty"`
	ToVersion      string  `json:"to_version,omitempty"`
	BinarySHA256   string  `json:"binary_sha256,omitempty"`
	ManifestDigest string  `json:"manifest_digest,omitempty"`
	Signer         string  `json:"signer,omitempty"`
	Health         *Health `json:"health,omitempty"`
	Reason         string  `json:"reason"`
}

type realGatewayClock struct{}

func (realGatewayClock) Now() time.Time                         { return time.Now() }
func (realGatewayClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

type verifiedGatewayArtifact struct {
	binaryBytes    []byte
	binarySHA256   string
	manifestDigest string
	signer         string
	toVersion      string
	offeredBuild   *version.Build
}

// gatewaySwapScript validates the streamed binary, backs up the active binary atomically to
// sw-vpnd.previous, replaces sw-vpnd atomically, and runs reconfigure without sleeping;
// post-swap /v1/health verification and automatic rollback are driven by UpgradeGateway.
const gatewaySwapScript = `set -eu; umask 077; d=/usr/local/sbin
t=$(mktemp $d/.sw-vpnd.XXXXXX); trap 'rm -f "$t"' EXIT
cat > "$t"; chmod 0755 "$t"; "$t" rules >/dev/null
if [ -x $d/sw-vpnd ]; then
  p=$(mktemp $d/.sw-vpnd-prev.XXXXXX)
  cp -p $d/sw-vpnd "$p"
  mv -f "$p" $d/sw-vpnd.previous
fi
mv -f "$t" $d/sw-vpnd
trap - EXIT
$d/sw-vpnd reconfigure`

const gatewayRollbackScript = `set -eu; umask 077; d=/usr/local/sbin
test -x $d/sw-vpnd.previous || { echo "no previous daemon to restore" >&2; exit 1; }
r=$(mktemp $d/.sw-vpnd.XXXXXX); trap 'rm -f "$r"' EXIT
cp -p $d/sw-vpnd.previous "$r"
mv -f "$r" $d/sw-vpnd
trap - EXIT
$d/sw-vpnd reconfigure`

// UpgradeGateway verifies a Linux amd64 sw-vpnd binary (and its signed release-manifest.json
// + .sig when supplied), atomically replaces and reconfigures the cloud gateway daemon, polls
// /v1/health with an injectable clock and timeout, and automatically rolls back to .previous
// with a structured gateway.upgrade.rolled_back evidence packet on any health failure.
func UpgradeGateway(ctx context.Context, opts GatewayUpgradeOptions) (GatewayUpgradeResult, error) {
	clk := opts.Clock
	if clk == nil {
		clk = realGatewayClock{}
	}
	r := opts.Runner
	if r == nil {
		r = runner.ExecRunner{}
	}
	artifact, err := verifyGatewayArtifact(opts, clk)
	if err != nil {
		return GatewayUpgradeResult{}, err
	}

	healthCheck := resolveGatewayHealthCheck(r, opts.Target, opts.HealthSocket, opts.HealthCheck)
	fromVersion, runningBuild := observeRunningGatewayVersion(ctx, r, opts.Target, healthCheck)
	toVersion := artifact.toVersion
	if toVersion == "" && artifact.offeredBuild != nil {
		toVersion = artifact.offeredBuild.Commit
	}

	base := GatewayUpgradeResult{
		Target:         opts.Target,
		FromVersion:    fromVersion,
		ToVersion:      toVersion,
		BinarySHA256:   artifact.binarySHA256,
		ManifestDigest: artifact.manifestDigest,
		Signer:         artifact.signer,
	}

	if opts.DryRun {
		base.DryRun = true
		if !opts.Force && artifact.offeredBuild != nil && runningBuild != nil && !artifact.offeredBuild.NewerThan(runningBuild) {
			base.Reason = "The running gateway daemon is the same build or newer, so it would be kept."
		} else {
			base.Reason = "A newer gateway daemon is available."
		}
		return base, nil
	}

	if !opts.Force && artifact.manifestDigest == "" && artifact.offeredBuild != nil && runningBuild != nil && !artifact.offeredBuild.NewerThan(runningBuild) {
		base.Reason = "The running gateway daemon is the same build or newer, so it was kept."
		return base, nil
	}

	healthTimeout := opts.HealthTimeout
	if healthTimeout <= 0 {
		healthTimeout = DefaultGatewayHealthTimeout
	}
	healthPoll := opts.HealthPoll
	if healthPoll <= 0 {
		healthPoll = DefaultGatewayHealthPoll
	}

	if _, err := RemoteCommand(ctx, r, opts.Target, bytes.NewReader(artifact.binaryBytes), "sh", "-c", gatewaySwapScript); err != nil {
		rbRes, rbErr := RollbackGateway(ctx, GatewayRollbackOptions{
			Target:         opts.Target,
			Runner:         r,
			HealthCheck:    healthCheck,
			HealthSocket:   opts.HealthSocket,
			Clock:          clk,
			HealthTimeout:  healthTimeout,
			HealthPoll:     healthPoll,
			EvidenceHome:   opts.EvidenceHome,
			FromVersion:    fromVersion,
			ToVersion:      toVersion,
			ManifestDigest: artifact.manifestDigest,
			ReasonCode:     "SW_VPN_UPGRADE_SWAP_FAILED",
			Cause:          err,
		})
		base.RolledBack = true
		base.Health = rbRes.Health
		base.Reason = rbRes.Reason
		return base, clierror.New("SW_VPN_UPGRADE", rbRes.Reason).WithCause(errors.Join(err, rbErr))
	}

	health, healthErr := waitForGatewayHealth(ctx, clk, healthTimeout, healthPoll, healthCheck)
	if healthErr != nil {
		rbRes, rbErr := RollbackGateway(ctx, GatewayRollbackOptions{
			Target:         opts.Target,
			Runner:         r,
			HealthCheck:    healthCheck,
			HealthSocket:   opts.HealthSocket,
			Clock:          clk,
			HealthTimeout:  healthTimeout,
			HealthPoll:     healthPoll,
			EvidenceHome:   opts.EvidenceHome,
			FromVersion:    fromVersion,
			ToVersion:      toVersion,
			ManifestDigest: artifact.manifestDigest,
			ReasonCode:     "SW_VPN_UPGRADE_HEALTH_FAILED",
			Cause:          healthErr,
		})
		base.RolledBack = true
		base.Health = rbRes.Health
		base.Reason = rbRes.Reason
		return base, clierror.New("SW_VPN_UPGRADE", rbRes.Reason).WithCause(errors.Join(healthErr, rbErr))
	}

	base.Upgraded = true
	base.Health = &health
	base.Reason = "The gateway's DNS, proxy and page now run the new daemon, and the work VPN stayed up."
	return base, nil
}

// RollbackGateway atomically restores /usr/local/sbin/sw-vpnd.previous, runs reconfigure,
// verifies /v1/health with an injectable clock and timeout, and emits a structured
// gateway.upgrade.rolled_back NDJSON evidence packet.
func RollbackGateway(ctx context.Context, opts GatewayRollbackOptions) (GatewayUpgradeResult, error) {
	clk := opts.Clock
	if clk == nil {
		clk = realGatewayClock{}
	}
	r := opts.Runner
	if r == nil {
		r = runner.ExecRunner{}
	}
	healthTimeout := opts.HealthTimeout
	if healthTimeout <= 0 {
		healthTimeout = DefaultGatewayHealthTimeout
	}
	healthPoll := opts.HealthPoll
	if healthPoll <= 0 {
		healthPoll = DefaultGatewayHealthPoll
	}
	healthCheck := resolveGatewayHealthCheck(r, opts.Target, opts.HealthSocket, opts.HealthCheck)

	_, restoreErr := RemoteCommand(ctx, r, opts.Target, nil, "sh", "-c", gatewayRollbackScript)
	var health Health
	var healthErr error
	if restoreErr == nil {
		health, healthErr = waitForGatewayHealth(ctx, clk, healthTimeout, healthPoll, healthCheck)
	}
	rollbackOK := restoreErr == nil && healthErr == nil

	reasonCode := opts.ReasonCode
	if reasonCode == "" {
		reasonCode = "SW_VPN_UPGRADE_ROLLED_BACK"
	}
	rollbackTarget := opts.FromVersion
	if rollbackTarget == "" {
		rollbackTarget = DefaultGatewayPreviousPath
	}

	summary := fmt.Sprintf("rolled back gateway daemon on %s to %s", opts.Target, rollbackTarget)
	if !rollbackOK {
		summary = fmt.Sprintf("gateway daemon rollback on %s failed verification", opts.Target)
	}
	detailErr := errors.Join(opts.Cause, restoreErr, healthErr)
	detail := summary
	if detailErr != nil {
		detail = detailErr.Error()
	}

	_ = updater.AppendUpgradeEvidence(opts.EvidenceHome, updater.UpgradeEvidence{
		SchemaVersion:  updater.EvidenceSchemaVersion,
		Kind:           updater.EvidenceKindGatewayRolled,
		Timestamp:      clk.Now().UTC().Format(time.RFC3339),
		HostOS:         runtime.GOOS,
		HostArch:       runtime.GOARCH,
		FromVersion:    opts.FromVersion,
		ToVersion:      opts.ToVersion,
		ManifestDigest: opts.ManifestDigest,
		ReasonCode:     reasonCode,
		Summary:        summary,
		Detail:         detail,
		RollbackTarget: rollbackTarget,
		RollbackOK:     rollbackOK,
		Target:         opts.Target,
	})

	result := GatewayUpgradeResult{
		Target:         opts.Target,
		Upgraded:       false,
		RolledBack:     true,
		FromVersion:    opts.FromVersion,
		ToVersion:      opts.ToVersion,
		ManifestDigest: opts.ManifestDigest,
		Reason:         summary,
	}
	if healthErr == nil && restoreErr == nil {
		result.Health = &health
	}
	if !rollbackOK {
		return result, clierror.New("SW_VPN_UPGRADE", summary).WithCause(errors.Join(restoreErr, healthErr))
	}
	return result, nil
}

func verifyGatewayArtifact(opts GatewayUpgradeOptions, clk updater.Clock) (verifiedGatewayArtifact, error) {
	if strings.TrimSpace(opts.BinaryPath) == "" {
		return verifiedGatewayArtifact{}, clierror.New("SW_VPN_UPGRADE", "gateway upgrade requires binary_path")
	}
	cleanPath := filepath.Clean(opts.BinaryPath)
	info, err := os.Stat(cleanPath)
	if err != nil {
		return verifiedGatewayArtifact{}, clierror.New("SW_VPN_UPGRADE", fmt.Sprintf("cannot inspect gateway daemon binary %s", cleanPath)).WithCause(err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxGatewayDaemonBinaryBytes {
		return verifiedGatewayArtifact{}, clierror.New("SW_VPN_UPGRADE", fmt.Sprintf("gateway daemon binary %s has invalid file mode or size", cleanPath))
	}
	if err := CheckDaemonBinary(cleanPath); err != nil {
		return verifiedGatewayArtifact{}, clierror.New("SW_UPDATE_BINARY_INVALID", err.Error()).WithCause(err)
	}
	binaryBytes, err := os.ReadFile(cleanPath) // #nosec G304 -- caller-supplied gateway binary path.
	if err != nil {
		return verifiedGatewayArtifact{}, clierror.New("SW_VPN_UPGRADE", fmt.Sprintf("cannot read gateway daemon binary %s", cleanPath)).WithCause(err)
	}
	sum := sha256.Sum256(binaryBytes)
	actualSHA := hex.EncodeToString(sum[:])

	out := verifiedGatewayArtifact{
		binaryBytes:  binaryBytes,
		binarySHA256: actualSHA,
	}
	if build, err := version.FileBuild(cleanPath); err == nil {
		out.offeredBuild = &build
	}

	hasManifest := len(opts.ManifestJSON) > 0 || opts.ManifestPath != "" || len(opts.SignaturePEM) > 0 || opts.SignaturePath != ""
	if !hasManifest {
		return out, nil
	}
	manifestRaw, err := loadGatewayPayload(opts.ManifestJSON, opts.ManifestPath, "SW_UPDATE_MANIFEST_MISSING", "release manifest")
	if err != nil {
		return verifiedGatewayArtifact{}, err
	}
	sigRaw, err := loadGatewayPayload(opts.SignaturePEM, opts.SignaturePath, "SW_UPDATE_SIGNATURE_MISSING", "release manifest signature")
	if err != nil {
		return verifiedGatewayArtifact{}, err
	}
	verified, err := updater.VerifySignedManifest(manifestRaw, sigRaw, updater.VerifyManifestOptions{
		HomeDir:     opts.EvidenceHome,
		SignersPath: opts.SignersPath,
		TrustRoots:  opts.TrustRoots,
		Clock:       clk,
	})
	if err != nil {
		return verifiedGatewayArtifact{}, err
	}
	platform := opts.Platform
	if platform == "" {
		platform = DefaultGatewayPlatform
	}
	plat, ok := verified.Manifest.Platforms[platform]
	if !ok {
		return verifiedGatewayArtifact{}, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("release manifest does not contain platform %s", platform))
	}
	comp, ok := plat.Components["sw-vpnd"]
	if !ok {
		comp, ok = plat.Components["sw-vpnd"]
	}
	if !ok {
		return verifiedGatewayArtifact{}, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("release manifest platform %s does not contain sw-vpnd", platform))
	}
	if comp.BinarySHA256 != actualSHA {
		return verifiedGatewayArtifact{}, clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("sw-vpnd binary SHA-256 %s does not match signed manifest %s", actualSHA, comp.BinarySHA256))
	}
	if comp.Size > 0 && comp.Size != int64(len(binaryBytes)) {
		return verifiedGatewayArtifact{}, clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("sw-vpnd binary size %d does not match signed manifest %d", len(binaryBytes), comp.Size))
	}
	out.manifestDigest = verified.Digest
	out.signer = verified.SignerPrincipal
	out.toVersion = verified.Manifest.Version
	return out, nil
}

func loadGatewayPayload(inline []byte, filePath, missingCode, label string) ([]byte, error) {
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

func resolveGatewayHealthCheck(r runner.Runner, target, socket string, custom func(context.Context) (Health, error)) func(context.Context) (Health, error) {
	if custom != nil {
		return custom
	}
	if socket != "" {
		return func(ctx context.Context) (Health, error) {
			return HealthAt(ctx, socket)
		}
	}
	return func(ctx context.Context) (Health, error) {
		out, err := RemoteCommand(ctx, r, target, nil, DefaultGatewayDaemonPath, "health")
		if err != nil {
			return Health{}, err
		}
		var h Health
		if err := json.Unmarshal(out, &h); err != nil {
			return Health{}, fmt.Errorf("decode gateway health: %w", err)
		}
		return h, nil
	}
}

func observeRunningGatewayVersion(ctx context.Context, r runner.Runner, target string, healthCheck func(context.Context) (Health, error)) (string, *version.Build) {
	if healthCheck != nil {
		if h, err := healthCheck(ctx); err == nil && h.Daemon != nil {
			b := BuildFromContract(*h.Daemon)
			ver := b.Version
			if ver == "" {
				ver = b.Commit
			}
			return ver, &b
		}
	}
	if out, err := RemoteCommand(ctx, r, target, nil, DefaultGatewayDaemonPath, "version"); err == nil {
		var wireBuild contract.BuildInfo
		if json.Unmarshal(out, &wireBuild) == nil {
			build := BuildFromContract(wireBuild)
			if build.Version != "" || build.Commit != "" {
				ver := build.Version
				if ver == "" {
					ver = build.Commit
				}
				return ver, &build
			}
		}
	}
	return "", nil
}

func waitForGatewayHealth(ctx context.Context, clk updater.Clock, timeout, poll time.Duration, check func(context.Context) (Health, error)) (Health, error) {
	deadline := clk.Now().Add(timeout)
	var lastHealth Health
	var lastErr error
	for {
		h, err := check(ctx)
		if err == nil {
			lastHealth = h
			if evalErr := evaluateGatewayHealth(h); evalErr == nil {
				return h, nil
			} else {
				lastErr = evalErr
			}
		} else {
			lastErr = err
		}
		if !clk.Now().Before(deadline) {
			if lastErr != nil {
				return lastHealth, fmt.Errorf("gateway /v1/health verification failed within %s: %w", timeout, lastErr)
			}
			return lastHealth, fmt.Errorf("gateway /v1/health did not become healthy within %s", timeout)
		}
		select {
		case <-ctx.Done():
			return lastHealth, fmt.Errorf("gateway /v1/health verification cancelled: %w", ctx.Err())
		case <-clk.After(poll):
		}
	}
}

func evaluateGatewayHealth(h Health) error {
	if len(h.Services) == 0 {
		return errors.New("gateway health reported no services")
	}
	for unit, state := range h.Services {
		if state != "active" {
			return fmt.Errorf("gateway service %s is %s", unit, state)
		}
	}
	if h.Tunnel != "" && h.Tunnel != "up" {
		return fmt.Errorf("gateway tunnel is %s", h.Tunnel)
	}
	if h.VPNDNS == "failed" {
		return errors.New("gateway VPN DNS check failed")
	}
	for _, problem := range h.Problems {
		if strings.Contains(problem, "runs an older build") || strings.Contains(problem, "Tailscale key expires") {
			continue
		}
		return fmt.Errorf("gateway health problem: %s", problem)
	}
	return nil
}
