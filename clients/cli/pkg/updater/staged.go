package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// The digest and channel checks shared by a download and a staged activation, and the
// activation of a release already committed under releases/ (sw update --staged).
//
// swd's live convergence stages a release with --stage-only --expect-manifest-digest, so
// the download it verified is the one committed, and later activates exactly that
// directory with --staged: nothing is resolved or downloaded a second time, so the release
// that becomes current is the one whose canonical manifest digest was pinned.

// checkPinned refuses a verified manifest whose canonical digest is not expect, or whose
// channel is not channel, before anything is committed or made current. An empty expect or
// channel pins nothing.
func checkPinned(verified VerifiedManifest, expect, channel string) error {
	if expect != "" && verified.Digest != expect {
		return clierror.New("SW_UPDATE_DIGEST_MISMATCH",
			fmt.Sprintf("release %s has canonical manifest digest %s, not the pinned %s; nothing was changed", verified.Manifest.Version, verified.Digest, expect))
	}
	if channel != "" && verified.Manifest.Channel != channel {
		return clierror.New("SW_UPDATE_CHANNEL_MISMATCH",
			fmt.Sprintf("release %s is signed for the %s channel, not the requested %s; nothing was changed", verified.Manifest.Version, verified.Manifest.Channel, channel))
	}
	return nil
}

// InstallStaged makes the release committed at opts.Staged current, from its own signed
// manifest and binaries. The directory must be a managed release under releases/. Its
// manifest signature is verified again, its canonical digest must equal
// opts.ExpectManifestDigest when set, its version opts.Version and its channel opts.Channel
// when set, and every component is checked against the manifest before anything changes.
func (m *Manager) InstallStaged(ctx context.Context, opts InstallOptions) (Result, error) {
	if err := m.validateHost(); err != nil {
		return Result{}, err
	}
	if m.Runner == nil {
		return Result{}, clierror.New("SW_UPDATE_INTERNAL", "updater dependencies are incomplete")
	}
	dir, err := m.managedReleaseDir(opts.Staged)
	if err != nil {
		return Result{}, err
	}
	verified, sigRaw, err := m.readAndVerifyManifest(dir, opts.SignersPath, opts.AllowDevSigners)
	if err != nil {
		return Result{}, err
	}
	if err := checkPinned(verified, opts.ExpectManifestDigest, opts.Channel); err != nil {
		return Result{}, err
	}
	if err := m.checkAntiRollback(verified.Manifest, opts.AllowDowngrade); err != nil {
		return Result{}, err
	}
	if opts.Version != "" && verified.Manifest.Version != opts.Version {
		return Result{}, clierror.New("SW_UPDATE_MANIFEST_INVALID",
			fmt.Sprintf("the staged release at %s is %s, not the requested %s", dir, verified.Manifest.Version, opts.Version))
	}
	name := filepath.Base(dir)
	if name != verified.Manifest.Version+"-"+verified.Digest12 {
		return Result{}, clierror.New("SW_UPDATE_INSTALLED_MISMATCH",
			fmt.Sprintf("the staged release directory %s does not name its manifest's version and digest", name))
	}
	returnChannel := opts.ReturnChannel
	if verified.Manifest.Channel == ChannelLocal {
		if saved := m.stagedReturnChannel(verified.Digest); saved != "" {
			returnChannel = saved
		}
	}
	// The release directory is its own source: stageAndCommitRelease finds it committed and
	// checks its manifest, signature and every component against the verified manifest.
	return m.runHostTransaction(ctx, transactionInput{
		releaseVersion:  verified.Manifest.Version,
		releaseDirName:  name,
		manifest:        verified.Manifest,
		canonicalBytes:  verified.CanonicalBytes,
		sigBytes:        sigRaw,
		manifestDigest:  verified.Digest,
		signerPrincipal: verified.SignerPrincipal,
		sourceDir:       dir,
		applyDaemon:     opts.ApplyDaemon,
		waitForDrain:    opts.WaitForDrain,
		ifIdle:          opts.IfIdle,
		returnChannel:   returnChannel,
		allowDowngrade:  opts.AllowDowngrade,
	})
}

func (m *Manager) stagedReturnChannel(manifestDigest string) string {
	raw, err := readBoundedRegularFile(m.HomeDir, m.stagedPath(), MaxStateFileBytes)
	if err != nil {
		return ""
	}
	var staged StagedRelease
	if err := json.Unmarshal(raw, &staged); err != nil {
		return ""
	}
	if staged.ManifestDigest != manifestDigest || !isValidReturnChannel(staged.ReturnChannel) {
		return ""
	}
	return staged.ReturnChannel
}

// managedReleaseDir is staged resolved to a directory directly under this host's releases/,
// or a refusal naming why it is not one.
func (m *Manager) managedReleaseDir(staged string) (string, error) {
	root, err := filepath.EvalSymlinks(releasesDir(m.installRoot()))
	if err != nil {
		return "", clierror.New("SW_UPDATE_STAGED_INVALID", "this host has no releases directory").WithCause(err)
	}
	dir, err := filepath.EvalSymlinks(filepath.Clean(staged))
	if err != nil {
		return "", clierror.New("SW_UPDATE_STAGED_INVALID", fmt.Sprintf("cannot read the staged release %s", staged)).WithCause(err)
	}
	if filepath.Dir(dir) != filepath.Clean(root) {
		return "", clierror.New("SW_UPDATE_STAGED_INVALID",
			fmt.Sprintf("%s is not a release directory under %s", staged, root))
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return "", clierror.New("SW_UPDATE_STAGED_INVALID", fmt.Sprintf("%s is not a directory", staged)).WithCause(err)
	}
	return dir, nil
}
