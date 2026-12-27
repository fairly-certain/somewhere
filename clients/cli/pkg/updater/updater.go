// Package updater installs verified Forge release binaries and switches versions atomically.
package updater

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

const (
	DefaultRepository = "fairly-certain/somewhere"
	ProductDirectory  = "somewhere"
)

// platforms are the release assets every version ships: the Mac host, and the
// Linux guests of Apple container (arm64) and Firecracker (amd64/arm64). Linux hosts
// run the matching Linux binary themselves.
var platforms = []string{"darwin-arm64", "linux-arm64", "linux-amd64"}

// SupportedHost reports whether Forge release management runs on this platform.
func SupportedHost(goos, goarch string) bool {
	return slices.Contains(platforms, goos+"-"+goarch)
}

// Release identifies one stable GitHub release.
type Release struct {
	Version string `json:"version" yaml:"version"`
	// ManifestURL, SignatureURL and AssetsBaseURL are set by a mirror source, which names
	// where the release files are; a GitHub source leaves them empty.
	ManifestURL   string `json:"manifest_url,omitempty" yaml:"manifest_url,omitempty"`
	SignatureURL  string `json:"signature_url,omitempty" yaml:"signature_url,omitempty"`
	AssetsBaseURL string `json:"assets_base_url,omitempty" yaml:"assets_base_url,omitempty"`
}

// Status reports whether the requested or latest release differs from the running binary.
type Status struct {
	Current         string `json:"current" yaml:"current"`
	Available       string `json:"available" yaml:"available"`
	UpdateAvailable bool   `json:"update_available" yaml:"update_available"`
	Channel         string `json:"channel,omitempty" yaml:"channel,omitempty"`
}

// Result describes an installed or activated release.
type Result struct {
	Version         string `json:"version" yaml:"version"`
	ActivePath      string `json:"active_path" yaml:"active_path"`
	PreviousTarget  string `json:"previous_target,omitempty" yaml:"previous_target,omitempty"`
	ManifestDigest  string `json:"manifest_digest,omitempty" yaml:"manifest_digest,omitempty"`
	ReleaseDir      string `json:"release_dir,omitempty" yaml:"release_dir,omitempty"`
	SignerPrincipal string `json:"signer_principal,omitempty" yaml:"signer_principal,omitempty"`
	DaemonApplied   bool   `json:"daemon_applied,omitempty" yaml:"daemon_applied,omitempty"`
	// Staged is true when the release is verified and committed under releases/ but not
	// current: --stage-only, or an update deferred or still waiting. Deferred and
	// DeferReason say why --if-idle did not apply it.
	Staged      bool   `json:"staged,omitempty" yaml:"staged,omitempty"`
	Deferred    bool   `json:"deferred,omitempty" yaml:"deferred,omitempty"`
	DeferReason string `json:"defer_reason,omitempty" yaml:"defer_reason,omitempty"`
	// WaitedForDrain is true when the update waited for Operations pinning the running
	// build to finish before it applied.
	WaitedForDrain bool `json:"waited_for_drain,omitempty" yaml:"waited_for_drain,omitempty"`
	// PendingPrivileged is true when a root-owned helper differs from the staged one;
	// PrivilegedHint is the command that installs it.
	PendingPrivileged bool   `json:"pending_privileged,omitempty" yaml:"pending_privileged,omitempty"`
	PrivilegedHint    string `json:"privileged_hint,omitempty" yaml:"privileged_hint,omitempty"`
	// RestartedSiblings lists managed sibling units restarted after swd passed its health gate.
	RestartedSiblings []string `json:"restarted_siblings,omitempty" yaml:"restarted_siblings,omitempty"`
	// DevOverride is populated when activating a ChannelLocal build records dev-override.json.
	DevOverride *DevOverride `json:"dev_override,omitempty" yaml:"dev_override,omitempty"`
	// ClearedDevOverride is true when activating a non-local channel release cleared an existing dev-override.json.
	ClearedDevOverride bool `json:"cleared_dev_override,omitempty" yaml:"cleared_dev_override,omitempty"`
}

// InstallOptions configures update execution.
type InstallOptions struct {
	Version     string `json:"version,omitempty" yaml:"version,omitempty"`
	From        string `json:"from,omitempty" yaml:"from,omitempty"`
	ApplyDaemon bool   `json:"apply_daemon,omitempty" yaml:"apply_daemon,omitempty"`
	SignersPath string `json:"signers_path,omitempty" yaml:"signers_path,omitempty"`
	// AllowDevSigners overrides Manager.AllowDevSigners when non-nil (e.g. from config.toml).
	AllowDevSigners []string `json:"allow_dev_signers,omitempty" yaml:"allow_dev_signers,omitempty"`
	// Channel (stable, beta or canary) and MirrorURL override the release source's own for
	// this run.
	Channel   string `json:"channel,omitempty" yaml:"channel,omitempty"`
	MirrorURL string `json:"mirror_url,omitempty" yaml:"mirror_url,omitempty"`
	// StageOnly verifies and commits the release without making it current.
	StageOnly bool `json:"stage_only,omitempty" yaml:"stage_only,omitempty"`
	// WaitForDrain waits for Operations that pin the running forged build to finish, then
	// resumes the update.
	WaitForDrain bool `json:"wait_for_drain,omitempty" yaml:"wait_for_drain,omitempty"`
	// IfIdle stages the release and applies it only when the host is idle.
	IfIdle bool `json:"if_idle,omitempty" yaml:"if_idle,omitempty"`
	// Staged activates the release already committed at this directory under releases/
	// instead of resolving and downloading one (InstallStaged).
	Staged string `json:"staged,omitempty" yaml:"staged,omitempty"`
	// ExpectManifestDigest refuses, before anything changes, a release whose canonical
	// manifest digest is not this sha256:<hex>.
	ExpectManifestDigest string `json:"expect_manifest_digest,omitempty" yaml:"expect_manifest_digest,omitempty"`
	// ReturnChannel records which channel a local dev override should return to
	// (defaults to "stable" when empty, or "canary" when "local").
	ReturnChannel string `json:"return_channel,omitempty" yaml:"return_channel,omitempty"`
	// AllowDowngrade permits installing a release whose epoch is below the recorded
	// per-channel anti-rollback floor in update-state.json.
	AllowDowngrade bool `json:"allow_downgrade,omitempty" yaml:"allow_downgrade,omitempty"`
}

// Source resolves and downloads authenticated release assets.
type Source interface {
	Resolve(context.Context, string) (Release, error)
	Download(context.Context, Release, string) error
}

// Manager owns the versioned installation and active links.
type Manager struct {
	Source         Source
	Runner         runner.Runner
	HomeDir        string
	CurrentVersion string
	HostOS         string
	HostArch       string
	VerifyBinary   func(string, string) error
	// VerifyComponent overrides component verification in tests; nil uses VerifyReleaseComponent.
	VerifyComponent func(string, string, string) error
	SmokeBinary     func(context.Context, string, string) error
	SwitchLink      func(string, string) error
	// BinaryRevision reads the commit a binary was built from; nil means
	// version.FileRevision.
	BinaryRevision func(string) (string, error)
	// Now names local-build installs; nil means time.Now.
	Now func() time.Time
	// TrustRoots overrides embedded trust roots in tests.
	TrustRoots      *TrustRootsConfig
	SignersPath     string
	AllowDevSigners []string
	Clock           Clock
	// HealthGateTimeout overrides DefaultHealthGateTimeout (15s).
	HealthGateTimeout time.Duration
	// GiveWayWait overrides DefaultGiveWayWait (3m), how long the health gate waits for the
	// old forged to finish giving way.
	GiveWayWait time.Duration
	// HealthGatePoll overrides DefaultHealthGatePoll (250ms).
	HealthGatePoll time.Duration
	// DiskAvailable overrides unix.Statfs in tests.
	DiskAvailable func(string) (uint64, error)
	DaemonSocket  string
	StorePath     string
	// ProbeDaemon, GiveWayDaemon, ReconcileSupervisor, StopDaemon, StartPreviousDaemon
	// allow deterministic fault-injection testing of the transaction state machine.
	ProbeDaemon         func(context.Context, string) (*DaemonRunning, error)
	GiveWayDaemon       func(context.Context, string, string) error
	ReconcileSupervisor func(context.Context, bool) (bool, error)
	StopDaemon          func(context.Context) error
	StartPreviousDaemon func(context.Context) error
	// RestartSiblings overrides the default OS sibling-unit restarter after swd passes its health gate.
	RestartSiblings func(context.Context) ([]SiblingRestartResult, error)
	// Idle decides --if-idle; nil treats an attached terminal as an interactive session.
	Idle IdleChecker
	// DrainTimeout and DrainPoll bound --wait-for-drain (DefaultDrainTimeout, DefaultDrainPoll);
	// the waits run on Clock.
	DrainTimeout time.Duration
	DrainPoll    time.Duration
	// PrivilegedTargets maps a privileged component to where its root-owned copy is
	// installed; nil uses the host's /usr/local paths. ReloadPrivileged reloads the
	// service after finalize-privileged installs one; nil restarts sw-machined on Linux.
	PrivilegedTargets map[string]string
	ReloadPrivileged  func(context.Context, string) error
	// ErrOut receives non-fatal activation notices (such as `sw` PATH conflicts); nil uses os.Stderr.
	ErrOut io.Writer
	// PathEnv overrides os.Getenv("PATH") when checking for `sw` shadowing; nil reads PATH.
	PathEnv func() string
}

// NewDefault creates the production updater backed by HTTPSReleaseSource: no gh CLI, and
// no credentials for a public repository. SOMEWHERE_GITHUB_TOKEN, GITHUB_TOKEN or GH_TOKEN
// is used when set.
func NewDefault(commandRunner runner.Runner, home, currentVersion string) *Manager {
	if commandRunner == nil {
		commandRunner = runner.ExecRunner{}
	}
	source := &HTTPSReleaseSource{Repository: DefaultRepository, Token: TokenFromEnv(os.Getenv)}
	return &Manager{
		Source: source, Runner: commandRunner, HomeDir: home, CurrentVersion: currentVersion,
		HostOS: runtime.GOOS, HostArch: runtime.GOARCH,
	}
}

// Check resolves a release without downloading it.
func (m *Manager) Check(ctx context.Context, requested string) (Status, error) {
	return m.CheckWithOptions(ctx, InstallOptions{Version: requested})
}

// sourceFor applies the per-run channel and mirror to an HTTPS source; any other source is
// used as it is.
func (m *Manager) sourceFor(opts InstallOptions) Source {
	https, ok := m.Source.(*HTTPSReleaseSource)
	if !ok || (opts.Channel == "" && opts.MirrorURL == "") {
		return m.Source
	}
	clone := *https
	if opts.Channel != "" {
		clone.Channel = opts.Channel
	}
	if opts.MirrorURL != "" {
		clone.MirrorURL = opts.MirrorURL
	}
	return &clone
}

// CheckWithOptions resolves a release for opts.Version, opts.Channel and opts.MirrorURL
// without downloading it.
func (m *Manager) CheckWithOptions(ctx context.Context, opts InstallOptions) (Status, error) {
	requested := opts.Version
	if err := m.validateHost(); err != nil {
		return Status{}, err
	}
	if m.Source == nil {
		return Status{}, clierror.New("SW_UPDATE_INTERNAL", "updater release source is unavailable")
	}
	release, err := m.sourceFor(opts).Resolve(ctx, requested)
	if err != nil {
		return Status{}, err
	}
	if err := validateVersion(release.Version); err != nil {
		return Status{}, err
	}
	current := m.currentInstalledVersion()
	return Status{Current: current, Available: release.Version, UpdateAvailable: release.Version != current, Channel: opts.Channel}, nil
}

// Install downloads, verifies, and activates a signed release.
func (m *Manager) Install(ctx context.Context, requested string) (Result, error) {
	return m.InstallWithOptions(ctx, InstallOptions{Version: requested})
}

// InstallWithOptions executes either a signed remote release install or a local build install.
func (m *Manager) InstallWithOptions(ctx context.Context, opts InstallOptions) (Result, error) {
	if opts.From != "" {
		return m.InstallLocalWithOptions(ctx, opts.From, opts)
	}
	if opts.Staged != "" {
		return m.InstallStaged(ctx, opts)
	}
	if err := m.validate(); err != nil {
		return Result{}, err
	}
	source := m.sourceFor(opts)
	release, err := source.Resolve(ctx, opts.Version)
	if err != nil {
		return Result{}, err
	}
	if err := validateVersion(release.Version); err != nil {
		return Result{}, err
	}
	temp, err := os.MkdirTemp("", "forge-update-")
	if err != nil {
		return Result{}, clierror.New("SW_UPDATE_TEMP_FAILED", "cannot create update workspace").WithCause(err)
	}
	defer func() { _ = os.RemoveAll(temp) }()

	// 1. Download manifest + signature first if source supports two-phase download,
	// otherwise download all release assets into temp.
	ms, twoPhase := source.(ManifestSource)
	if twoPhase {
		if err := ms.DownloadManifest(ctx, release, temp); err != nil {
			return Result{}, err
		}
	} else {
		if err := source.Download(ctx, release, temp); err != nil {
			return Result{}, err
		}
	}

	// 2. Verify signed manifest BEFORE extracting or downloading component binaries.
	verified, sigRaw, err := m.readAndVerifyManifest(temp, opts.SignersPath, opts.AllowDevSigners)
	if err != nil {
		return Result{}, err
	}
	if verified.Manifest.Version != release.Version {
		return Result{}, clierror.New("SW_UPDATE_MANIFEST_INVALID",
			fmt.Sprintf("manifest version %q does not match resolved release %q", verified.Manifest.Version, release.Version))
	}
	if err := checkPinned(verified, opts.ExpectManifestDigest, opts.Channel); err != nil {
		return Result{}, err
	}
	if err := m.checkAntiRollback(verified.Manifest, opts.AllowDowngrade); err != nil {
		return Result{}, err
	}

	if twoPhase {
		if err := ms.DownloadComponents(ctx, release, verified.Manifest, temp); err != nil {
			return Result{}, err
		}
	}

	// 3. Extract and verify all component archives listed in the verified manifest.
	extracted := filepath.Join(temp, "extracted")
	for platform, plat := range verified.Manifest.Platforms {
		for compName, comp := range plat.Components {
			archivePath := filepath.Join(temp, comp.Archive)
			if err := verifyFileDigest(archivePath, comp.ArchiveSHA256, comp.Archive); err != nil {
				return Result{}, err
			}
			destination := filepath.Join(extracted, platform, compName)
			if err := extractComponent(archivePath, compName, destination); err != nil {
				return Result{}, err
			}
			gotBinDigest, gotSize, err := fileSHA256AndSize(destination)
			if err != nil {
				return Result{}, clierror.New("SW_UPDATE_CHECKSUM_FAILED", fmt.Sprintf("cannot hash %s/%s", platform, compName)).WithCause(err)
			}
			if gotBinDigest != comp.BinarySHA256 || gotSize != comp.Size {
				return Result{}, clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("binary verification failed for %s/%s", platform, compName))
			}
			if err := m.verifyComponent(destination, platform, compName); err != nil {
				return Result{}, err
			}
		}
		for bundleID, entry := range plat.Bundles {
			if entry.Archive == "" {
				continue
			}
			if !isSafeBundleFilename(entry.Archive) {
				return Result{}, clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("unsafe bundle archive name %q for %s/%s", entry.Archive, platform, bundleID))
			}
			bundleEnabled := false
			if platform == m.platform() {
				bundleDir := filepath.Join(m.HomeDir, ".local", "state", "somewhere", "bundles", bundleID)
				_, installed, chkErr := resolveBundleVersionDir(m.HomeDir, bundleDir)
				if chkErr != nil {
					return Result{}, clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("inspect installed bundle %s", bundleID)).WithCause(chkErr)
				}
				bundleEnabled = installed
			}
			archivePath := filepath.Join(temp, entry.Archive)
			if _, statErr := os.Lstat(archivePath); errors.Is(statErr, os.ErrNotExist) {
				if bundleEnabled {
					return Result{}, clierror.New("SW_UPDATE_DOWNLOAD_FAILED", fmt.Sprintf("release bundle archive %s for enabled bundle %s is missing", entry.Archive, bundleID))
				}
				continue
			} else if statErr != nil {
				return Result{}, clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("stat bundle archive %s", archivePath)).WithCause(statErr)
			}
			archiveBytes, readErr := readRegularNoFollowBounded(archivePath, maxBundleArchiveBytes)
			if readErr != nil {
				return Result{}, clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("read bundle archive %s", archivePath)).WithCause(readErr)
			}
			if gotArchive := "sha256:" + sha256BytesHex(archiveBytes); gotArchive != entry.ArchiveSHA256 {
				return Result{}, clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("bundle archive %s digest %s does not match manifest %s", entry.Archive, gotArchive, entry.ArchiveSHA256))
			}
			extractedFiles, exErr := extractBundleTarGz(archiveBytes)
			if exErr != nil {
				return Result{}, clierror.New("SW_UPDATE_BUNDLE_INVALID", fmt.Sprintf("extract bundle archive %s", entry.Archive)).WithCause(exErr)
			}
			if err := stageBundleFilesDir(filepath.Join(extracted, platform, ReleaseBundlesDir, bundleID), entry.ExecutableName, extractedFiles); err != nil {
				return Result{}, clierror.New("SW_UPDATE_BUNDLE_FAILED", fmt.Sprintf("stage extracted bundle %s/%s", platform, bundleID)).WithCause(err)
			}
		}
	}

	smoke := m.SmokeBinary
	if smoke == nil {
		smoke = m.smokeTest
	}
	if err := smoke(ctx, filepath.Join(extracted, m.platform(), "somewhere"), cmp.Or(verified.Manifest.BuildVersion, release.Version)); err != nil {
		return Result{}, err
	}

	releaseDirName := release.Version + "-" + verified.Digest12
	return m.runHostTransaction(ctx, transactionInput{
		releaseVersion:  release.Version,
		releaseDirName:  releaseDirName,
		manifest:        verified.Manifest,
		canonicalBytes:  verified.CanonicalBytes,
		sigBytes:        sigRaw,
		manifestDigest:  verified.Digest,
		signerPrincipal: verified.SignerPrincipal,
		sourceDir:       extracted,
		applyDaemon:     opts.ApplyDaemon,
		stageOnly:       opts.StageOnly,
		waitForDrain:    opts.WaitForDrain,
		ifIdle:          opts.IfIdle,
		returnChannel:   opts.ReturnChannel,
		allowDowngrade:  opts.AllowDowngrade,
	})
}

func (m *Manager) readAndVerifyManifest(tempDir, optSignersPath string, optAllowDevSigners []string) (VerifiedManifest, []byte, error) {
	manifestPath := filepath.Join(tempDir, ManifestFilename)
	manifestRaw, err := os.ReadFile(filepath.Clean(manifestPath)) // #nosec G304 -- staging temp dir.
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return VerifiedManifest{}, nil, clierror.New("SW_UPDATE_MANIFEST_MISSING", "release-manifest.json is missing from release").WithCause(err)
		}
		return VerifiedManifest{}, nil, clierror.New("SW_UPDATE_MANIFEST_INVALID", "cannot read release-manifest.json").WithCause(err)
	}
	sigPath := filepath.Join(tempDir, ManifestSignatureFilename)
	sigRaw, err := os.ReadFile(filepath.Clean(sigPath)) // #nosec G304 -- staging temp dir.
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return VerifiedManifest{}, nil, clierror.New("SW_UPDATE_SIGNATURE_MISSING", "release-manifest.sig is missing from release").WithCause(err)
		}
		return VerifiedManifest{}, nil, clierror.New("SW_UPDATE_SIGNATURE_INVALID", "cannot read release-manifest.sig").WithCause(err)
	}
	signersPath := m.SignersPath
	if optSignersPath != "" {
		signersPath = optSignersPath
	}
	verified, err := VerifySignedManifest(manifestRaw, sigRaw, VerifyManifestOptions{
		HomeDir:         m.HomeDir,
		SignersPath:     signersPath,
		TrustRoots:      m.TrustRoots,
		AllowDevSigners: m.effectiveAllowDevSigners(optAllowDevSigners),
		Clock:           m.clock(),
	})
	if err != nil {
		return VerifiedManifest{}, nil, err
	}
	return verified, sigRaw, nil
}

func (m *Manager) effectiveAllowDevSigners(override []string) []string {
	if override != nil {
		return override
	}
	return m.AllowDevSigners
}

// ReadDevOverride reads dev-override.json from home's install root using bounded regular reads.
func ReadDevOverride(home string) (DevOverride, bool, error) {
	return readDevOverrideFileUnder(home, filepath.Join(InstallRoot(home), DevOverrideFilename))
}

// Rollback swaps the active and previously active release/version links without downloading.
// It enforces any recorded per-channel anti-rollback floor unless called via RollbackWithOptions
// with AllowDowngrade=true.
func (m *Manager) Rollback() (Result, error) {
	return m.RollbackWithOptions(RollbackOptions{AllowDowngrade: false})
}

// RollbackWithOptions swaps the active and previously active release/version links without
// downloading, enforcing the recorded per-channel anti-rollback floor unless opts.AllowDowngrade is true.
func (m *Manager) RollbackWithOptions(opts RollbackOptions) (Result, error) {
	if err := m.validateHost(); err != nil {
		return Result{}, err
	}
	root := m.installRoot()
	platform := m.platform()
	active := m.activePath()
	curLink := currentLink(root)
	prevLink := previousLink(root)

	activeTarget, err := trustedLink(active, root, platform)
	if err != nil {
		return Result{}, err
	}
	previousTarget, err := trustedLink(prevLink, root, platform)
	if err != nil {
		return Result{}, clierror.New("SW_ROLLBACK_UNAVAILABLE", "no previous Forge version is recorded").WithCause(err)
	}

	curTarget, hasCurrent, err := optionalTrustedLink(curLink, root, platform)
	if err != nil {
		return Result{}, err
	}

	// Stage 0 rollback: fail closed on missing/malformed manifest and check anti-rollback
	// floor BEFORE flipping any symlink (current, previous, or active).
	prevParts, _ := filepath.Rel(filepath.Clean(root), filepath.Clean(previousTarget))
	prevIsStage0 := strings.HasPrefix(prevParts, "releases"+string(os.PathSeparator)) &&
		!strings.HasSuffix(prevParts, string(os.PathSeparator)+"somewhere") &&
		!strings.HasSuffix(prevParts, string(os.PathSeparator)+"forge")
	var targetManifest *ReleaseManifest
	if prevIsStage0 {
		manifestPath := filepath.Join(previousTarget, ManifestFilename)
		raw, readErr := readBoundedRegularFile(m.HomeDir, manifestPath, MaxManifestBytes)
		if readErr != nil {
			if errors.Is(readErr, os.ErrNotExist) {
				return Result{}, clierror.New("SW_UPDATE_MANIFEST_MISSING", "rollback target release-manifest.json is missing").WithCause(readErr)
			}
			return Result{}, clierror.New("SW_UPDATE_MANIFEST_INVALID", "cannot read rollback target release-manifest.json").WithCause(readErr)
		}
		parsed, _, _, digest12, parseErr := ParseReleaseManifest(raw)
		if parseErr != nil {
			return Result{}, parseErr
		}
		wantDirName := parsed.Version + "-" + digest12
		if filepath.Base(previousTarget) != wantDirName {
			return Result{}, clierror.New(
				"SW_UPDATE_INSTALLED_MISMATCH",
				fmt.Sprintf("the rollback release directory %s does not name its manifest's version and digest (%s)", filepath.Base(previousTarget), wantDirName),
			)
		}
		if err := m.checkAntiRollbackFloor(parsed, opts.AllowDowngrade); err != nil {
			return Result{}, err
		}
		targetManifest = &parsed
	} else {
		if err := m.checkLegacyRollbackFloor(versionFromTarget(previousTarget), opts.AllowDowngrade); err != nil {
			return Result{}, err
		}
	}

	// Stage 0 rollback: current -> releases/<cur> and previous -> releases/<prev> (or legacy versions/<prev>/...).
	if hasCurrent {
		fromChannel := m.releaseChannel(curTarget)
		if prevIsStage0 {
			// Both current and previous point at releases/<ver>-<digest12> directories.
			if err := m.switchLink(curTarget, prevLink); err != nil {
				return Result{}, err
			}
			if err := m.switchLink(previousTarget, curLink); err != nil {
				restoreErr := m.switchLink(previousTarget, prevLink)
				return Result{}, errors.Join(err, restoreErr)
			}
			wantActive := filepath.Join(curLink, platform, "somewhere")
			if activeTarget != wantActive {
				if err := m.switchLink(wantActive, active); err != nil {
					restoreCur := m.switchLink(curTarget, curLink)
					restorePrev := m.switchLink(previousTarget, prevLink)
					return Result{}, errors.Join(err, restoreCur, restorePrev)
				}
			}
			res := Result{
				Version:        versionFromTarget(previousTarget),
				ActivePath:     active,
				PreviousTarget: curTarget,
				ReleaseDir:     previousTarget,
			}
			if err := m.syncStateForRelease(previousTarget, fromChannel, &res); err != nil {
				return Result{}, err
			}
			if targetManifest != nil {
				if err := m.clearStagedAndUpdateFloor(*targetManifest, opts.AllowDowngrade); err != nil {
					return Result{}, err
				}
			}
			return res, nil
		}

		// Previous is a legacy versions/<ver>/<platform>/forge path while current is Stage 0.
		if err := m.switchLink(curTarget, prevLink); err != nil {
			return Result{}, err
		}
		if err := m.switchLink(previousTarget, active); err != nil {
			restorePrev := m.switchLink(previousTarget, prevLink)
			return Result{}, errors.Join(err, restorePrev)
		}
		if err := os.Remove(curLink); err != nil && !errors.Is(err, os.ErrNotExist) {
			restoreActive := m.switchLink(activeTarget, active)
			restorePrev := m.switchLink(previousTarget, prevLink)
			return Result{}, errors.Join(err, restoreActive, restorePrev)
		}
		res := Result{
			Version:        versionFromTarget(previousTarget),
			ActivePath:     active,
			PreviousTarget: curTarget,
		}
		if err := m.syncStateForLegacyTarget(previousTarget, &res); err != nil {
			return Result{}, err
		}
		return res, nil
	}

	// Pure legacy rollback (versions/ to versions/), or rollback from legacy active to Stage 0 release.
	if prevIsStage0 {
		fromChannel := version.ChannelOf(versionFromTarget(activeTarget))
		if err := m.switchLink(activeTarget, prevLink); err != nil {
			return Result{}, err
		}
		if err := m.switchLink(previousTarget, curLink); err != nil {
			restorePrev := m.switchLink(previousTarget, prevLink)
			return Result{}, errors.Join(err, restorePrev)
		}
		wantActive := filepath.Join(curLink, platform, "somewhere")
		if err := m.switchLink(wantActive, active); err != nil {
			restorePrev := m.switchLink(previousTarget, prevLink)
			return Result{}, errors.Join(err, restorePrev)
		}
		res := Result{
			Version:        versionFromTarget(previousTarget),
			ActivePath:     active,
			PreviousTarget: activeTarget,
			ReleaseDir:     previousTarget,
		}
		if err := m.syncStateForRelease(previousTarget, fromChannel, &res); err != nil {
			return Result{}, err
		}
		if targetManifest != nil {
			if err := m.clearStagedAndUpdateFloor(*targetManifest, opts.AllowDowngrade); err != nil {
				return Result{}, err
			}
		}
		return res, nil
	}

	if err := m.switchLink(activeTarget, prevLink); err != nil {
		return Result{}, err
	}
	if err := m.switchLink(previousTarget, active); err != nil {
		restoreErr := m.switchLink(previousTarget, prevLink)
		return Result{}, errors.Join(err, restoreErr)
	}
	res := Result{Version: versionFromTarget(previousTarget), ActivePath: active, PreviousTarget: activeTarget}
	if err := m.syncStateForLegacyTarget(previousTarget, &res); err != nil {
		return Result{}, err
	}
	return res, nil
}

func (m *Manager) releaseChannel(releaseDir string) string {
	manifestPath := filepath.Join(releaseDir, ManifestFilename)
	raw, err := readBoundedRegularFile(m.HomeDir, manifestPath, MaxManifestBytes)
	if err != nil {
		return ""
	}
	manifest, _, _, _, err := ParseReleaseManifest(raw)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(manifest.Channel)
}

func (m *Manager) syncStateForLegacyTarget(targetPath string, result *Result) error {
	cleared, err := m.clearDevOverride()
	if err != nil {
		return err
	}
	result.ClearedDevOverride = cleared

	ver := versionFromTarget(targetPath)
	channel := version.ChannelOf(ver)
	installedAt := m.clock().Now().UTC().Format(time.RFC3339)
	serviceUnit := daemonServiceUnit(m.HostOS)
	var sha string
	if digest, _, hErr := fileSHA256AndSize(targetPath); hErr == nil {
		sha = normalizeSHA256Digest(digest)
	}
	if err := WriteComponentReceipt(m.HomeDir, ComponentReceipt{
		SchemaVersion: ComponentReceiptSchemaVersion,
		Component:     "somewhere",
		Version:       ver,
		Channel:       channel,
		DevOverride:   false,
		InstalledPath: m.activePath(),
		BinarySHA256:  sha,
		ServiceUnit:   serviceUnit,
		InstalledAt:   installedAt,
	}); err != nil {
		return err
	}
	swdTarget := filepath.Join(filepath.Dir(targetPath), "swd")
	if info, statErr := os.Stat(swdTarget); statErr == nil && info.Mode().IsRegular() {
		swdSHA := ""
		if digest, _, hErr := fileSHA256AndSize(swdTarget); hErr == nil {
			swdSHA = normalizeSHA256Digest(digest)
		}
		if err := WriteComponentReceipt(m.HomeDir, ComponentReceipt{
			SchemaVersion: ComponentReceiptSchemaVersion,
			Component:     "swd",
			Version:       ver,
			Channel:       channel,
			DevOverride:   false,
			InstalledPath: swdTarget,
			BinarySHA256:  swdSHA,
			ServiceUnit:   serviceUnit,
			InstalledAt:   installedAt,
		}); err != nil {
			return err
		}
		if unitPath, unitName := artifactCacheUnitInfo(m.HomeDir, m.HostOS); unitPath != "" {
			if _, uErr := os.Stat(unitPath); uErr == nil {
				if err := WriteComponentReceipt(m.HomeDir, ComponentReceipt{
					SchemaVersion: ComponentReceiptSchemaVersion,
					Component:     "sw-artifact-cache",
					Version:       ver,
					Channel:       channel,
					DevOverride:   false,
					InstalledPath: swdTarget,
					BinarySHA256:  swdSHA,
					ServiceUnit:   unitName,
					InstalledAt:   installedAt,
				}); err != nil {
					return err
				}
			} else if err := RemoveComponentReceipt(m.HomeDir, "sw-artifact-cache"); err != nil {
				return err
			}
		} else if err := RemoveComponentReceipt(m.HomeDir, "sw-artifact-cache"); err != nil {
			return err
		}
	} else {
		if err := RemoveComponentReceipt(m.HomeDir, "swd"); err != nil {
			return err
		}
		if err := RemoveComponentReceipt(m.HomeDir, "sw-artifact-cache"); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) syncStateForRelease(releaseDir, fromChannel string, result *Result) error {
	manifestPath := filepath.Join(releaseDir, ManifestFilename)
	raw, err := readBoundedRegularFile(m.HomeDir, manifestPath, MaxManifestBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot read rollback target release-manifest.json").WithCause(err)
	}
	manifest, _, digest, _, err := ParseReleaseManifest(raw)
	if err != nil {
		return err
	}
	in := transactionInput{
		releaseVersion: manifest.Version,
		manifest:       manifest,
		manifestDigest: digest,
	}
	if manifest.Channel == ChannelLocal {
		if existing, ok, readErr := readDevOverrideFileUnder(m.HomeDir, m.devOverridePath()); readErr == nil && ok && isValidReturnChannel(existing.ReturnChannel) {
			in.returnChannel = existing.ReturnChannel
		} else {
			in.returnChannel = normalizeReturnChannel(fromChannel)
		}
		lease, err := m.writeDevOverride(in)
		if err != nil {
			return err
		}
		result.DevOverride = &lease
	} else {
		cleared, err := m.clearDevOverride()
		if err != nil {
			return err
		}
		result.ClearedDevOverride = cleared
	}
	return m.writeHostComponentReceipts(in, releaseDir)
}

func (m *Manager) validate() error {
	if err := m.validateHost(); err != nil {
		return err
	}
	if m.Source == nil || m.Runner == nil {
		return clierror.New("SW_UPDATE_INTERNAL", "updater dependencies are incomplete")
	}
	return nil
}

func (m *Manager) validateHost() error {
	if m.HomeDir == "" {
		return clierror.New("SW_HOME_UNAVAILABLE", "cannot determine user home")
	}
	if !SupportedHost(m.HostOS, m.HostArch) {
		return clierror.New("SW_UPDATE_HOST_REQUIRED", fmt.Sprintf("release management must run on a supported host (%s), not %s/%s", strings.Join(platforms, ", "), m.HostOS, m.HostArch)).
			WithHint("Run Somewhere updates on the Mac or Linux host, then use sw machine sync-cli to install the guest companion")
	}
	return nil
}

// platform is the host's os-arch, as release assets and install paths name it.
func (m *Manager) platform() string { return m.HostOS + "-" + m.HostArch }

func (m *Manager) verifyComponent(path, platform, component string) error {
	if component == "somewhere" || component == "sw" || component == "forge" {
		return m.verifyBinary(path, platform)
	}
	if m.VerifyComponent != nil {
		return m.VerifyComponent(path, platform, component)
	}
	if m.VerifyBinary != nil {
		// Preserve test stub behavior when tests only stub VerifyBinary.
		return m.VerifyBinary(path, platform)
	}
	return VerifyReleaseComponent(path, platform, component)
}
