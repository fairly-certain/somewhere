package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// The immutable release store under ~/.local/share/somewhere/releases:
// staging a release directory beside the others, syncing every file, and
// committing with one atomic directory rename.

func stageAndCommitRelease(root, releaseDirName string, manifestBytes, sigBytes []byte, manifest ReleaseManifest, sourceDir string) (string, error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot create install root directory").WithCause(err)
	}
	releases := releasesDir(root)
	if info, err := os.Lstat(releases); errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(releases, 0o755); err != nil {
			return "", clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot create releases directory").WithCause(err)
		}
	} else if err != nil {
		return "", clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot inspect releases directory").WithCause(err)
	} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", clierror.New("SW_UPDATE_COLLISION", "refusing to stage Forge through an unmanaged releases path")
	}

	destination := filepath.Join(releases, releaseDirName)
	if info, err := os.Lstat(destination); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", clierror.New("SW_UPDATE_COLLISION", "refusing to trust an unmanaged release path")
		}
		if err := verifyExistingRelease(root, releaseDirName, manifestBytes, sigBytes, manifest); err != nil {
			return "", err
		}
		return destination, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot inspect installed release").WithCause(err)
	}

	stage, err := os.MkdirTemp(releases, ".stage-"+releaseDirName+"-")
	if err != nil {
		return "", clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot stage release").WithCause(err)
	}
	defer func() { _ = os.RemoveAll(stage) }()

	if err := writeSyncedFile(filepath.Join(stage, ManifestFilename), manifestBytes, 0o644); err != nil {
		return "", err
	}
	if len(sigBytes) > 0 {
		if err := writeSyncedFile(filepath.Join(stage, ManifestSignatureFilename), sigBytes, 0o644); err != nil {
			return "", err
		}
	}
	for platform, plat := range manifest.Platforms {
		for compName := range plat.Components {
			src := filepath.Join(sourceDir, platform, compName)
			dst := filepath.Join(stage, platform, compName)
			if err := copyFile(src, dst, 0o755); err != nil {
				return "", err
			}
		}
	}
	if err := os.Chmod(stage, 0o755); err != nil {
		return "", clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot set permissions on staged release").WithCause(err)
	}
	if err := os.Rename(stage, destination); err != nil { //nolint:forbidigo // ok(files): stageAndCommitRelease syncs every copied file before this directory rename
		return "", clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot commit staged release").WithCause(err)
	}
	return destination, nil
}

func verifyExistingRelease(root, releaseDirName string, manifestBytes, sigBytes []byte, manifest ReleaseManifest) error {
	resolvedRoot, rootErr := filepath.EvalSymlinks(root)
	releasePath := filepath.Join(releasesDir(root), releaseDirName)
	resolvedRelease, relErr := filepath.EvalSymlinks(releasePath)
	if rootErr != nil || relErr != nil || filepath.Clean(resolvedRelease) != filepath.Join(filepath.Clean(resolvedRoot), "releases", releaseDirName) {
		return clierror.New("SW_UPDATE_COLLISION", "refusing to trust release through an unmanaged symlink").
			WithCause(errors.Join(rootErr, relErr))
	}
	existingManifest, err := os.ReadFile(filepath.Clean(filepath.Join(releasePath, ManifestFilename))) // #nosec G304 -- verified managed path.
	if err != nil {
		return clierror.New("SW_UPDATE_INSTALLED_INVALID", "cannot verify the existing installed release manifest").WithCause(err)
	}
	if sha256.Sum256(existingManifest) != sha256.Sum256(manifestBytes) {
		return clierror.New("SW_UPDATE_INSTALLED_MISMATCH", fmt.Sprintf("installed release %s manifest differs from the verified release", releaseDirName))
	}
	if len(sigBytes) > 0 {
		existingSig, err := os.ReadFile(filepath.Clean(filepath.Join(releasePath, ManifestSignatureFilename))) // #nosec G304 -- verified managed path.
		if err != nil {
			return clierror.New("SW_UPDATE_INSTALLED_INVALID", "cannot verify the existing installed release signature").WithCause(err)
		}
		if sha256.Sum256(existingSig) != sha256.Sum256(sigBytes) {
			return clierror.New("SW_UPDATE_INSTALLED_MISMATCH", fmt.Sprintf("installed release %s signature differs from the verified release", releaseDirName))
		}
	}
	for platform, plat := range manifest.Platforms {
		for compName, comp := range plat.Components {
			compPath := filepath.Join(releasePath, platform, compName)
			info, err := os.Lstat(compPath)
			if err != nil {
				return clierror.New("SW_UPDATE_INSTALLED_INVALID", fmt.Sprintf("missing installed component %s/%s", platform, compName)).WithCause(err)
			}
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o111 == 0 {
				return clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("installed component %s/%s is not a managed executable file", platform, compName))
			}
			gotDigest, _, err := fileSHA256AndSize(compPath)
			if err != nil {
				return clierror.New("SW_UPDATE_INSTALLED_INVALID", fmt.Sprintf("cannot hash installed component %s/%s", platform, compName)).WithCause(err)
			}
			if gotDigest != comp.BinarySHA256 {
				return clierror.New("SW_UPDATE_INSTALLED_MISMATCH", fmt.Sprintf("installed %s/%s binary differs from the verified release", platform, compName))
			}
		}
	}
	return nil
}

func writeSyncedFile(destination string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot create release directory").WithCause(err)
	}
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode) // #nosec G304 -- destination is inside staged temp dir.
	if err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot create release file").WithCause(err)
	}
	if _, err := out.Write(data); err != nil {
		_ = out.Close()
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot write release file").WithCause(err)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot sync release file").WithCause(err)
	}
	if err := out.Close(); err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot close release file").WithCause(err)
	}
	return nil
}

func copyFile(source, destination string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot create platform directory").WithCause(err)
	}
	in, err := os.Open(filepath.Clean(source)) // #nosec G304 -- staged source binary.
	if err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot open staged binary").WithCause(err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode) // #nosec G304 -- staged destination binary.
	if err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot create installed binary").WithCause(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot copy installed binary").WithCause(err)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot sync installed binary").WithCause(err)
	}
	if err := out.Close(); err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot close installed binary").WithCause(err)
	}
	return nil
}

func sha256BytesHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
