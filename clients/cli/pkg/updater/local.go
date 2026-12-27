package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

const maxComponentBinaryBytes int64 = 256 << 20

// InstallLocal installs a locally built Forge from directory, laid out as
// make build-all / build-cross writes dist/: <os>-<arch>/<component> per platform.
func (m *Manager) InstallLocal(ctx context.Context, directory string) (Result, error) {
	return m.InstallLocalWithOptions(ctx, directory, InstallOptions{})
}

// InstallLocalWithOptions installs a locally built Forge from directory with transaction options.
func (m *Manager) InstallLocalWithOptions(ctx context.Context, directory string, opts InstallOptions) (Result, error) {
	if err := m.validateHost(); err != nil {
		return Result{}, err
	}
	if m.Runner == nil {
		return Result{}, clierror.New("SW_UPDATE_INTERNAL", "updater dependencies are incomplete")
	}
	manifestPath := filepath.Join(directory, ManifestFilename)
	sigPath := filepath.Join(directory, ManifestSignatureFilename)
	hasManifest, err := pathExistsLstat(manifestPath)
	if err != nil {
		return Result{}, clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("cannot inspect %s", manifestPath)).WithCause(err)
	}
	hasSig, err := pathExistsLstat(sigPath)
	if err != nil {
		return Result{}, clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("cannot inspect %s", sigPath)).WithCause(err)
	}
	// Fail closed: if either release-manifest.json or release-manifest.sig is present,
	// require both and verify strictly through VerifySignedManifest.
	if hasManifest || hasSig {
		return m.installSignedLocal(ctx, directory, manifestPath, sigPath, opts)
	}
	if opts.ExpectManifestDigest != "" {
		return Result{}, clierror.New(
			"SW_UPDATE_MANIFEST_MISSING",
			"--expect-manifest-digest requires a signed release-manifest.json and release-manifest.sig in --from",
		)
	}
	hostPlatform := m.platform()
	present := make([]string, 0, len(platforms))
	for _, platform := range platforms {
		binary := filepath.Join(directory, platform, "somewhere")
		if _, err := os.Stat(binary); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return Result{}, clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("cannot inspect %s", binary)).WithCause(err)
		}
		if err := m.verifyBinary(binary, platform); err != nil {
			return Result{}, err
		}
		for _, spec := range HostComponents(platform) {
			if spec.Name == "somewhere" {
				continue
			}
			compPath := filepath.Join(directory, platform, spec.Name)
			if _, err := os.Stat(compPath); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return Result{}, clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("cannot inspect %s", compPath)).WithCause(err)
			}
			if err := m.verifyComponent(compPath, platform, spec.Name); err != nil {
				return Result{}, err
			}
		}
		present = append(present, platform)
	}
	if !slices.Contains(present, hostPlatform) {
		return Result{}, clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("%s has no %s/somewhere for this host", directory, hostPlatform)).
			WithHint("build every platform with make build-all, then pass its dist directory")
	}
	identity, err := m.localIdentity(ctx, filepath.Join(directory, hostPlatform, "somewhere"))
	if err != nil {
		return Result{}, err
	}
	now := m.clock().Now
	if m.Now != nil {
		now = m.Now
	}
	name := "dev-" + now().UTC().Format("20060102T150405Z") + "-" + identity.Commit
	if !version.IsLocalBuild(name) {
		return Result{}, clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("build commit %q is not a plain Git commit", identity.Commit)).
			WithHint("build from a clean, committed tree so the install names the exact commit")
	}
	if err := m.sameCommit(directory, present, identity.Commit); err != nil {
		return Result{}, err
	}

	manifest, canonical, digest, digest12, err := m.buildLocalManifest(directory, name, identity.Commit, now().UTC(), present)
	if err != nil {
		return Result{}, err
	}

	releaseDirName := name + "-" + digest12
	return m.runHostTransaction(ctx, transactionInput{
		releaseVersion: name,
		releaseDirName: releaseDirName,
		manifest:       manifest,
		canonicalBytes: canonical,
		manifestDigest: digest,
		sourceDir:      directory,
		applyDaemon:    opts.ApplyDaemon,
		stageOnly:      opts.StageOnly,
		waitForDrain:   opts.WaitForDrain,
		ifIdle:         opts.IfIdle,
		returnChannel:  opts.ReturnChannel,
	})
}

func pathExistsLstat(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func (m *Manager) installSignedLocal(ctx context.Context, directory, manifestPath, sigPath string, opts InstallOptions) (Result, error) {
	manifestRaw, err := readRegularNoFollowBounded(manifestPath, MaxManifestBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Result{}, clierror.New("SW_UPDATE_MANIFEST_MISSING", "release-manifest.sig is present without release-manifest.json")
		}
		return Result{}, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot read %s", manifestPath)).WithCause(err)
	}
	sigRaw, err := readRegularNoFollowBounded(sigPath, MaxManifestBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Result{}, clierror.New("SW_UPDATE_SIGNATURE_MISSING", "release-manifest.json is present without release-manifest.sig; refusing unsigned local manifest")
		}
		return Result{}, clierror.New("SW_UPDATE_SIGNATURE_INVALID", fmt.Sprintf("cannot read %s", sigPath)).WithCause(err)
	}
	signersPath := m.SignersPath
	if opts.SignersPath != "" {
		signersPath = opts.SignersPath
	}
	verified, err := VerifySignedManifest(manifestRaw, sigRaw, VerifyManifestOptions{
		HomeDir:         m.HomeDir,
		SignersPath:     signersPath,
		TrustRoots:      m.TrustRoots,
		AllowDevSigners: m.effectiveAllowDevSigners(opts.AllowDevSigners),
		Clock:           m.clock(),
	})
	if err != nil {
		return Result{}, err
	}
	if err := checkPinned(verified, opts.ExpectManifestDigest, ""); err != nil {
		return Result{}, err
	}
	if err := m.checkAntiRollback(verified.Manifest, opts.AllowDowngrade); err != nil {
		return Result{}, err
	}
	hostPlatform := m.platform()
	hostRelease, hasHost := verified.Manifest.Platforms[hostPlatform]
	if !hasHost {
		return Result{}, clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("signed manifest in %s has no %s platform entry", directory, hostPlatform))
	}
	if _, hasSomewhere := hostRelease.Components["somewhere"]; !hasSomewhere {
		return Result{}, clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("signed manifest in %s has no %s/somewhere component", directory, hostPlatform))
	}
	for platform, plat := range verified.Manifest.Platforms {
		for compName, comp := range plat.Components {
			compPath := filepath.Join(directory, platform, compName)
			info, statErr := os.Lstat(compPath)
			if statErr != nil {
				return Result{}, clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("signed manifest references missing %s/%s", platform, compName)).WithCause(statErr)
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return Result{}, clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("component %s/%s must be a regular file", platform, compName))
			}
			if comp.Size <= 0 || comp.Size > maxComponentBinaryBytes {
				return Result{}, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("component %s/%s has invalid manifest size %d", platform, compName, comp.Size))
			}
			if info.Size() != comp.Size {
				return Result{}, clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("component %s/%s size %d does not match verified manifest size %d", platform, compName, info.Size(), comp.Size))
			}
			gotDigest, gotSize, hashErr := fileSHA256AndSizeBounded(compPath, comp.Size)
			if hashErr != nil {
				return Result{}, clierror.New("SW_UPDATE_CHECKSUM_FAILED", fmt.Sprintf("cannot hash %s/%s", platform, compName)).WithCause(hashErr)
			}
			if gotDigest != comp.BinarySHA256 || gotSize != comp.Size {
				return Result{}, clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("component %s/%s does not match verified manifest", platform, compName))
			}
			if err := m.verifyComponent(compPath, platform, compName); err != nil {
				return Result{}, err
			}
		}
	}
	releaseDirName := verified.Manifest.Version + "-" + verified.Digest12
	return m.runHostTransaction(ctx, transactionInput{
		releaseVersion:  verified.Manifest.Version,
		releaseDirName:  releaseDirName,
		manifest:        verified.Manifest,
		canonicalBytes:  verified.CanonicalBytes,
		sigBytes:        sigRaw,
		manifestDigest:  verified.Digest,
		signerPrincipal: verified.SignerPrincipal,
		sourceDir:       directory,
		applyDaemon:     opts.ApplyDaemon,
		stageOnly:       opts.StageOnly,
		waitForDrain:    opts.WaitForDrain,
		ifIdle:          opts.IfIdle,
		returnChannel:   opts.ReturnChannel,
		allowDowngrade:  opts.AllowDowngrade,
	})
}

func fileSHA256AndSizeBounded(path string, expectedSize int64) (string, int64, error) {
	if expectedSize <= 0 || expectedSize > maxComponentBinaryBytes {
		return "", 0, fmt.Errorf("invalid expected size %d for %s", expectedSize, path)
	}
	f, err := openRegularNoFollow(filepath.Clean(path))
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if info.Size() != expectedSize {
		return "", info.Size(), fmt.Errorf("file %s size %d does not match expected %d", path, info.Size(), expectedSize)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, expectedSize+1))
	if err != nil {
		return "", 0, err
	}
	if n != expectedSize {
		return "", n, fmt.Errorf("file %s read %d bytes, expected %d", path, n, expectedSize)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// ReadRegularNoFollowBounded reads a regular, non-symlink file up to maxBytes
// through a single no-follow file descriptor.
func ReadRegularNoFollowBounded(path string, maxBytes int64) ([]byte, error) {
	return readRegularNoFollowBounded(path, maxBytes)
}

func readRegularNoFollowBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := openRegularNoFollow(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d bytes", path, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}

func (m *Manager) buildLocalManifest(directory, releaseName, commit string, buildTime time.Time, present []string) (ReleaseManifest, []byte, string, string, error) {
	platformsMap := make(map[string]PlatformRelease, len(present))
	if err := scanDistLayout(directory, platformsMap); err != nil {
		return ReleaseManifest{}, nil, "", "", err
	}
	manifest := ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       releaseName,
		Channel:       ChannelLocal,
		Commit:        commit,
		BuildDate:     buildTime.Format(time.RFC3339),
		Protocols:     DefaultProtocols(),
		Platforms:     platformsMap,
	}
	canonical, err := EncodeReleaseManifest(manifest)
	if err != nil {
		return ReleaseManifest{}, nil, "", "", err
	}
	_, digest, digest12, err := CanonicalizeManifest(canonical)
	if err != nil {
		return ReleaseManifest{}, nil, "", "", err
	}
	return manifest, canonical, digest, digest12, nil
}

// sameCommit refuses a build directory holding a Go binary built from another
// commit than the host binary's, such as a companion left from an earlier
// build-all. Rust binaries are skipped because Go buildinfo cannot inspect them.
func (m *Manager) sameCommit(directory string, present []string, commit string) error {
	revision := m.BinaryRevision
	if revision == nil {
		revision = version.FileRevision
	}
	for _, platform := range present {
		for _, spec := range HostComponents(platform) {
			if !spec.IsGo {
				continue
			}
			binary := filepath.Join(directory, platform, spec.Name)
			if _, statErr := os.Stat(binary); errors.Is(statErr, os.ErrNotExist) {
				continue
			} else if statErr != nil {
				return clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("cannot inspect %s", binary)).WithCause(statErr)
			}
			built, err := revision(binary)
			if err != nil {
				return clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("cannot read the build commit of %s", binary)).WithCause(err)
			}
			if built != "" && !strings.HasPrefix(built, commit) {
				return clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("%s/%s was built from %.12s, not %s", platform, spec.Name, built, commit)).
					WithHint("rebuild every platform from one commit with make build-all")
			}
		}
	}
	return nil
}

// localIdentity runs the host binary and checks it is a Forge build for this host.
func (m *Manager) localIdentity(ctx context.Context, binary string) (version.Info, error) {
	return m.hostIdentity(ctx, binary, "the local host binary", "the local host binary is not a Forge build for this host")
}
