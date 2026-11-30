package updater

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

// Which targets the active, current, and previous links may point at:
// - current/<platform>/forge -> releases/<ver>-<digest12>/<platform>/forge
// - releases/<ver>-<digest12>/<platform>/forge
// - releases/<ver>-<digest12>
// - legacy versions/<ver>/<platform>/forge

func optionalTrustedLink(path, root, platform string) (string, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, clierror.New("SW_UPDATE_ACTIVATE_FAILED", "cannot inspect rollback link").WithCause(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return "", false, clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("refusing to replace unrelated rollback path %s", path))
	}
	target, err := trustedLink(path, root, platform)
	if err != nil {
		return "", false, err
	}
	return target, true, nil
}

func trustedLink(path, root, platform string) (string, error) {
	target, err := os.Readlink(path)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(target) {
		target = filepath.Clean(filepath.Join(filepath.Dir(path), target))
	}
	cleanRoot := filepath.Clean(root)
	relative, err := filepath.Rel(cleanRoot, filepath.Clean(target))
	if err != nil {
		return "", clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("refusing to replace unrelated Forge link %s", path)).WithCause(err)
	}
	parts := strings.Split(relative, string(os.PathSeparator))
	resolvedRoot, rootErr := filepath.EvalSymlinks(root)
	resolvedTarget, targetErr := filepath.EvalSymlinks(target)

	switch {
	case len(parts) == 3 && parts[0] == "current" && parts[1] == platform && (parts[2] == "somewhere" || parts[2] == "forge"):
		// Verify current itself resolves strictly to releases/<ver>-<digest12>.
		currentTarget, curErr := trustedLink(currentLink(root), root, platform)
		if curErr != nil {
			return "", curErr
		}
		curRel, relErr := filepath.Rel(cleanRoot, filepath.Clean(currentTarget))
		if relErr != nil || rootErr != nil || targetErr != nil {
			return "", clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("refusing to trust Forge link through an unmanaged symlink for %s", path)).
				WithCause(errors.Join(relErr, rootErr, targetErr))
		}
		wantResolved := filepath.Join(filepath.Clean(resolvedRoot), curRel, platform, parts[2])
		if filepath.Clean(resolvedTarget) != wantResolved {
			return "", clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("refusing to trust Forge link through an unmanaged symlink for %s", path))
		}
		if err := verifyExecutableRegularFile(resolvedTarget, path); err != nil {
			return "", err
		}
		return target, nil

	case len(parts) == 2 && parts[0] == "releases" && managedReleaseDir(parts[1]):
		if rootErr != nil || targetErr != nil || filepath.Clean(resolvedTarget) != filepath.Join(filepath.Clean(resolvedRoot), relative) {
			return "", clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("refusing to trust Forge link through an unmanaged symlink for %s", path)).
				WithCause(errors.Join(rootErr, targetErr))
		}
		binPath := filepath.Join(resolvedTarget, platform, "somewhere")
		if _, statErr := os.Lstat(binPath); errors.Is(statErr, os.ErrNotExist) {
			binPath = filepath.Join(resolvedTarget, platform, "forge")
		}
		if err := verifyExecutableRegularFile(binPath, path); err != nil {
			return "", err
		}
		return target, nil

	case len(parts) == 4 && parts[0] == "releases" && managedReleaseDir(parts[1]) && parts[2] == platform && (parts[3] == "somewhere" || parts[3] == "forge"):
		if rootErr != nil || targetErr != nil || filepath.Clean(resolvedTarget) != filepath.Join(filepath.Clean(resolvedRoot), relative) {
			return "", clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("refusing to trust Forge link through an unmanaged symlink for %s", path)).
				WithCause(errors.Join(rootErr, targetErr))
		}
		if err := verifyExecutableRegularFile(target, path); err != nil {
			return "", err
		}
		return target, nil

	case len(parts) == 4 && parts[0] == "versions" && managedName(parts[1]) && parts[2] == platform && (parts[3] == "somewhere" || parts[3] == "forge"):
		if rootErr != nil || targetErr != nil || filepath.Clean(resolvedTarget) != filepath.Join(filepath.Clean(resolvedRoot), relative) {
			return "", clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("refusing to trust Forge link through an unmanaged symlink for %s", path)).
				WithCause(errors.Join(rootErr, targetErr))
		}
		if err := verifyExecutableRegularFile(target, path); err != nil {
			return "", err
		}
		return target, nil

	default:
		return "", clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("refusing to replace unrelated Forge link %s", path))
	}
}

func verifyExecutableRegularFile(filePath, linkPath string) error {
	info, err := os.Lstat(filePath)
	if err != nil {
		return clierror.New("SW_UPDATE_LINK_INVALID", fmt.Sprintf("Forge link %s has a missing target", linkPath)).WithCause(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("refusing to trust non-executable Forge target for %s", linkPath))
	}
	return nil
}

// isManagedBinLinkTarget reports whether path is a symlink pointing inside root
// (current/, releases/, versions/, or daemons/).
func isManagedBinLink(linkPath, root string) (string, bool, error) {
	info, err := os.Lstat(linkPath)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, clierror.New("SW_UPDATE_ACTIVATE_FAILED", fmt.Sprintf("cannot inspect %s", linkPath)).WithCause(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return "", true, clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("refusing to replace unrelated executable %s", linkPath))
	}
	target, err := os.Readlink(linkPath)
	if err != nil {
		return "", true, clierror.New("SW_UPDATE_ACTIVATE_FAILED", fmt.Sprintf("cannot read symlink %s", linkPath)).WithCause(err)
	}
	absTarget := target
	if !filepath.IsAbs(absTarget) {
		absTarget = filepath.Clean(filepath.Join(filepath.Dir(linkPath), absTarget))
	}
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(absTarget))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return target, true, clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("refusing to replace unrelated Forge link %s", linkPath))
	}
	parts := strings.Split(rel, string(os.PathSeparator))
	if len(parts) < 2 {
		return target, true, clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("refusing to replace unrelated Forge link %s", linkPath))
	}
	switch parts[0] {
	case "current", "releases", "versions", "daemons":
		return target, true, nil
	default:
		return target, true, clierror.New("SW_UPDATE_COLLISION", fmt.Sprintf("refusing to replace unrelated Forge link %s", linkPath))
	}
}

// managedReleaseDir reports whether name has the form <managedName>-<12 lowercase hex>.
func managedReleaseDir(name string) bool {
	ver, ok := splitReleaseDirVersion(name)
	return ok && managedName(ver)
}

func splitReleaseDirVersion(name string) (string, bool) {
	if len(name) <= 13 || name[len(name)-13] != '-' {
		return "", false
	}
	suffix := name[len(name)-12:]
	for _, r := range suffix {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return "", false
		}
	}
	return name[:len(name)-13], true
}

// managedName reports whether a release or version name is one Forge installed: a
// channel release (stable, beta or canary) or a local build (dev-<stamp>-<commit>).
func managedName(value string) bool {
	return version.IsChannelRelease(value) || version.IsLocalBuild(value)
}

func validateVersion(value string) error {
	if !version.IsChannelRelease(value) {
		return clierror.New("SW_UPDATE_VERSION_INVALID", fmt.Sprintf("invalid release version %q", value))
	}
	return nil
}

func versionFromTarget(target string) string {
	parts := strings.Split(filepath.Clean(target), string(os.PathSeparator))
	for index, part := range parts {
		if part == "releases" && index+1 < len(parts) {
			if ver, ok := splitReleaseDirVersion(parts[index+1]); ok {
				return ver
			}
			return parts[index+1]
		}
		if part == "versions" && index+1 < len(parts) {
			return parts[index+1]
		}
	}
	return "unknown"
}
