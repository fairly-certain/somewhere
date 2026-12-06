package multivpn

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// ErrInsecureRootPath is returned when a root-helper path contains a symlink,
// non-root owner, or group/world-writable component.
var ErrInsecureRootPath = errors.New("SW_VPN_HELPER_INSECURE_PATH")

// ErrOpenVPNHashMismatch is returned when the pinned OpenVPN binary's SHA-256
// does not match the digest locked by `sw admin vpn multi-helper install`.
var ErrOpenVPNHashMismatch = errors.New("SW_VPN_OPENVPN_HASH_MISMATCH")

// ErrForbiddenRootField is returned when a v2/root-mode upsert supplies a path or
// executable override field instead of inline config content.
var ErrForbiddenRootField = errors.New("SW_VPN_HELPER_FIELD_FORBIDDEN")

// SHA256File returns the lowercase hex SHA-256 digest of path.
func SHA256File(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- caller validates path before hashing
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyFileSHA256 checks that path exists as a regular file and matches expectedHex.
func VerifyFileSHA256(path, expectedHex string) error {
	expected := strings.ToLower(strings.TrimSpace(expectedHex))
	if expected == "" {
		return nil
	}
	got, err := SHA256File(path)
	if err != nil {
		return fmt.Errorf("%w: hash %s: %w", ErrOpenVPNHashMismatch, path, err)
	}
	if got != expected {
		return fmt.Errorf("%w: %s has sha256 %s, expected %s", ErrOpenVPNHashMismatch, path, got, expected)
	}
	return nil
}

// ValidateLoopbackListenAddr ensures a proxy listen address binds only to localhost/loopback.
func ValidateLoopbackListenAddr(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("%w: invalid listen address %q: %w", ErrForbiddenRootField, addr, err)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("%w: proxy listen address %q must bind to loopback (127.0.0.1 or ::1)", ErrForbiddenRootField, addr)
	}
	return nil
}

type rootPathOps struct {
	lstat        func(string) (os.FileInfo, error)
	evalSymlinks func(string) (string, error)
	checkMode    func(string, os.FileInfo) error
}

func defaultRootPathOps() rootPathOps {
	return rootPathOps{
		lstat:        os.Lstat,
		evalSymlinks: filepath.EvalSymlinks,
		checkMode:    checkRootOwnedMode,
	}
}

// ValidateRootOwnedPath checks every existing path component from `/` down to `target`:
// no component may be a symlink (except standard OS root symlinks like `/var` -> `private/var`
// and `/tmp` -> `private/tmp` on macOS, or `/var/run` -> `/run` on Linux, when resolved cleanly),
// and every component must be owned by uid 0 and not writable by group or others (0o022), except
// macOS `/var/run` and `/private/var/run` with gid <= 1 (0775 root:daemon).
// If allowMissingLeaf is true, the final component need not exist yet.
func ValidateRootOwnedPath(target string, allowMissingLeaf bool) error {
	return validateRootOwnedPathWithOps(target, allowMissingLeaf, defaultRootPathOps())
}

func validateRootOwnedPathWithOps(target string, allowMissingLeaf bool, ops rootPathOps) error {
	cleaned := filepath.Clean(target)
	if !filepath.IsAbs(cleaned) {
		return fmt.Errorf("%w: path %q must be absolute", ErrInsecureRootPath, target)
	}
	root := string(filepath.Separator)
	rootInfo, err := ops.lstat(root)
	if err != nil {
		return fmt.Errorf("%w: stat %s: %w", ErrInsecureRootPath, root, err)
	}
	if err := ops.checkMode(root, rootInfo); err != nil {
		return err
	}
	parts := strings.Split(strings.TrimPrefix(cleaned, root), root)
	cur := root
	for i, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		isLeaf := i == len(parts)-1
		info, err := ops.lstat(cur)
		if err != nil {
			if isLeaf && allowMissingLeaf && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("%w: stat %s: %w", ErrInsecureRootPath, cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// On macOS, `/var` -> `private/var` and `/var/run` -> `private/var/run` are system-root symlinks;
			// on Linux, `/var/run` -> `/run`.
			if !isTrustedSystemSymlink(cur) {
				return fmt.Errorf("%w: %s must not be a symlink", ErrInsecureRootPath, cur)
			}
			if err := ops.checkMode(cur, info); err != nil {
				return err
			}
			resolved, rErr := ops.evalSymlinks(cur)
			if rErr != nil {
				return fmt.Errorf("%w: resolve symlink %s: %w", ErrInsecureRootPath, cur, rErr)
			}
			if err := validateResolvedComponents(resolved, ops); err != nil {
				return err
			}
			continue
		}
		if err := ops.checkMode(cur, info); err != nil {
			return err
		}
	}
	return nil
}

func validateResolvedComponents(resolved string, ops rootPathOps) error {
	cleaned := filepath.Clean(resolved)
	if !filepath.IsAbs(cleaned) {
		return fmt.Errorf("%w: resolved path %q must be absolute", ErrInsecureRootPath, resolved)
	}
	root := string(filepath.Separator)
	parts := strings.Split(strings.TrimPrefix(cleaned, root), root)
	cur := root
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := ops.lstat(cur)
		if err != nil {
			return fmt.Errorf("%w: stat symlink target %s: %w", ErrInsecureRootPath, cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: resolved component %s must not be a symlink", ErrInsecureRootPath, cur)
		}
		if err := ops.checkMode(cur, info); err != nil {
			return err
		}
	}
	return nil
}

func isTrustedSystemSymlink(path string) bool {
	switch path {
	case "/var", "/var/run", "/tmp", "/etc":
		return true
	default:
		return false
	}
}
