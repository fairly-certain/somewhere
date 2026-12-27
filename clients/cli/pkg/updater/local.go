package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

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

	manifest, canonical, digest, digest12, err := m.loadOrBuildLocalManifest(directory, name, identity.Commit, now().UTC(), present)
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

func (m *Manager) loadOrBuildLocalManifest(directory, releaseName, commit string, buildTime time.Time, present []string) (ReleaseManifest, []byte, string, string, error) {
	manifestPath := filepath.Join(directory, ManifestFilename)
	raw, err := os.ReadFile(filepath.Clean(manifestPath)) // #nosec G304 -- local dist directory.
	if err == nil {
		manifest, canonical, digest, digest12, parseErr := ParseReleaseManifest(raw)
		if parseErr != nil {
			return ReleaseManifest{}, nil, "", "", parseErr
		}
		if manifest.Channel != ChannelLocal {
			return ReleaseManifest{}, nil, "", "", clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("local manifest channel %q must be %q", manifest.Channel, ChannelLocal))
		}
		for platform, plat := range manifest.Platforms {
			for compName, comp := range plat.Components {
				compPath := filepath.Join(directory, platform, compName)
				gotDigest, gotSize, hashErr := fileSHA256AndSize(compPath)
				if hashErr != nil {
					return ReleaseManifest{}, nil, "", "", clierror.New("SW_UPDATE_LOCAL_INVALID", fmt.Sprintf("local manifest references missing %s/%s", platform, compName)).WithCause(hashErr)
				}
				if gotDigest != comp.BinarySHA256 || gotSize != comp.Size {
					return ReleaseManifest{}, nil, "", "", clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("local component %s/%s does not match manifest", platform, compName))
				}
			}
		}
		return manifest, canonical, digest, digest12, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return ReleaseManifest{}, nil, "", "", clierror.New("SW_UPDATE_MANIFEST_INVALID", "cannot read local release manifest").WithCause(err)
	}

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
