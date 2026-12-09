package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

const (
	bundleCurrentFile = ".current"
	bundleClassesDir  = ".classes"
	bundleClassLatest = "latest.json"
	bundleLockFile    = ".lock"
)

type bundleFileSpec struct {
	data []byte
	mode os.FileMode
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// isDigestDirName reports whether name matches a content-addressed generation
// subdirectory written by Rust swd or Go CLI (<64-hex> or sha256-<64-hex>).
func isDigestDirName(name string) bool {
	if isLowerHex64(name) {
		return true
	}
	if rest, ok := strings.CutPrefix(name, "sha256-"); ok {
		return isLowerHex64(rest)
	}
	return false
}

// validateBundleID rejects empty, path-bearing, hidden, or non-identifier bundle IDs
// before any filesystem operation touches a bundle root.
func validateBundleID(bundleID string) error {
	if bundleID == "" || len(bundleID) > 64 {
		return clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("invalid bundle ID %q: must be 1..64 characters", bundleID))
	}
	if bundleID == "." || bundleID == ".." || strings.HasPrefix(bundleID, ".") {
		return clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("invalid bundle ID %q: must not be dot-prefixed", bundleID))
	}
	if strings.ContainsAny(bundleID, `/\`) || filepath.Base(bundleID) != bundleID {
		return clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("invalid bundle ID %q: must not contain path separators", bundleID))
	}
	for i := 0; i < len(bundleID); i++ {
		c := bundleID[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isAlphaNum {
				return clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("invalid bundle ID %q: must start with [a-z0-9]", bundleID))
			}
			continue
		}
		if !isAlphaNum && c != '-' && c != '_' && c != '.' {
			return clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("invalid bundle ID %q: contains disallowed character %q", bundleID, c))
		}
	}
	return nil
}

// validateExecutableName ensures a bundle executable filename is a single non-hidden
// path segment with no separators or traversal.
func validateExecutableName(name string) error {
	if name == "" || name == "." || name == ".." || strings.HasPrefix(name, ".") || strings.ContainsAny(name, `/\`) || filepath.Base(name) != name {
		return clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("invalid bundle executable name %q", name))
	}
	return nil
}

// rejectSymlinkDir fails when path exists and is a symlink or non-directory.
func rejectSymlinkDir(path string) error {
	info, err := os.Lstat(path) // #nosec G703 -- caller validates bundle root/ID containment before lstat.
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return clierror.New("SW_BUNDLE_WRITE_FAILED", fmt.Sprintf("stat %s", path)).WithCause(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("refusing symlink bundle path %s", path))
	}
	if !info.IsDir() {
		return clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("bundle path %s is not a directory", path))
	}
	return nil
}

// rejectSymlinkFile fails when path exists and is a symlink or non-regular file.
func rejectSymlinkFile(path string) error {
	info, err := os.Lstat(path) // #nosec G703 -- caller validates parent containment before lstat.
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return clierror.New("SW_BUNDLE_WRITE_FAILED", fmt.Sprintf("stat %s", path)).WithCause(err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("refusing symlink or non-regular bundle file %s", path))
	}
	return nil
}

func dirExists(path string) bool {
	info, err := os.Lstat(path) // #nosec G703 -- caller validates path before lstat.
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir()
}

// safeBundleDir validates bundleID, anchors it strictly beneath bundlesRoot, and
// refuses symlinked roots or target directories before any mutation.
func safeBundleDir(bundlesRoot, bundleID string) (string, error) {
	if err := validateBundleID(bundleID); err != nil {
		return "", err
	}
	cleanRoot := filepath.Clean(bundlesRoot)
	if err := rejectSymlinkDir(cleanRoot); err != nil {
		return "", err
	}
	target := filepath.Join(cleanRoot, bundleID)
	rel, err := filepath.Rel(cleanRoot, target)
	if err != nil || rel != bundleID || strings.ContainsAny(rel, `/\`) {
		return "", clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("bundle path %q escapes root %q", bundleID, cleanRoot))
	}
	if err := rejectSymlinkDir(target); err != nil {
		return "", err
	}
	return target, nil
}

// canonicalBundlesRoot returns the single canonical writable bundle store root shared by
// online swd upgrades (`paths.state/bundles`) and offline CLI publishes:
//   - Beside an explicit store DB (`daemon.store` or `SW_STORE`, matching `swd --store`),
//   - Under an explicit state dir (`daemon.stateDir` or `SW_STATE_DIR`),
//   - Beside `daemon.socket` ONLY when that directory already co-locates `swd.db` or `bundles`
//     (so moving `--socket` independently of `--store` still aligns with `swd::serve::Paths::of`),
//   - Under `<dir(config)>/bundles` when an explicit `--config` path is used with no daemon paths
//     (e.g. isolated unit tests),
//   - Otherwise `$HOME/.local/state/somewhere/bundles` matching `swd::serve::Paths::of`.
func canonicalBundlesRoot(options *globalOptions, daemon daemonPaths) (string, error) {
	if store := firstNonEmpty(daemon.store, os.Getenv("SW_STORE")); store != "" {
		return filepath.Join(filepath.Dir(store), "bundles"), nil
	}
	if state := firstNonEmpty(daemon.stateDir, os.Getenv("SW_STATE_DIR")); state != "" {
		return filepath.Join(state, "bundles"), nil
	}
	if sock := strings.TrimSpace(daemon.socket); sock != "" {
		sockDir := filepath.Dir(sock)
		if fileExists(filepath.Join(sockDir, "swd.db")) || dirExists(filepath.Join(sockDir, "bundles")) {
			return filepath.Join(sockDir, "bundles"), nil
		}
		if options != nil && strings.TrimSpace(options.configPath) != "" && filepath.Clean(sockDir) == filepath.Clean(filepath.Dir(options.configPath)) {
			return filepath.Join(sockDir, "bundles"), nil
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".local", "state", "somewhere", "bundles"), nil
	}
	if options != nil && strings.TrimSpace(options.configPath) != "" {
		return filepath.Join(filepath.Dir(options.configPath), "bundles"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state", "somewhere", "bundles"), nil
}

// bundleReadRoots returns bundle roots in swd's exact boot precedence order:
// canonical writable root (`state/bundles`) first, then legacy `config/bundles` when distinct.
func bundleReadRoots(options *globalOptions, daemon daemonPaths) ([]string, error) {
	primary, err := canonicalBundlesRoot(options, daemon)
	if err != nil {
		return nil, err
	}
	roots := []string{filepath.Clean(primary)}
	if cfgDir, err := configDir(options); err == nil {
		legacy := filepath.Clean(filepath.Join(cfgDir, "bundles"))
		if legacy != roots[0] {
			roots = append(roots, legacy)
		}
	}
	return roots, nil
}

// resolveExistingBundleDir finds bundleID in swd's boot precedence order (`state/bundles`
// before legacy `config/bundles`), falling back to the primary canonical path when absent.
func resolveExistingBundleDir(roots []string, bundleID string) (string, error) {
	if err := validateBundleID(bundleID); err != nil {
		return "", err
	}
	for _, root := range roots {
		candidate, err := safeBundleDir(root, bundleID)
		if err != nil {
			continue
		}
		if _, ok := resolveActiveBundleDir(candidate); ok {
			return candidate, nil
		}
	}
	if len(roots) == 0 {
		return "", clierror.New("SW_BUNDLE_INVALID", "no bundle root available")
	}
	return safeBundleDir(roots[0], bundleID)
}

func generationDigestHex(genDigest string) (string, error) {
	hexPart := strings.TrimPrefix(strings.TrimSpace(genDigest), "sha256:")
	if !isLowerHex64(hexPart) {
		return "", clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("invalid generation digest %q", genDigest))
	}
	return hexPart, nil
}

func hasDigestSubdirs(bundleDir string) bool {
	entries, err := os.ReadDir(bundleDir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !isDigestDirName(name) {
			continue
		}
		if info, statErr := os.Lstat(filepath.Join(bundleDir, name)); statErr == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
			return true
		}
	}
	return false
}

// resolveActiveBundleDirChecked resolves <bundleDir> to its active generation payload
// directory and returns an explicit error when a CAS store has a missing or invalid `.current`.
func resolveActiveBundleDirChecked(bundleDir string) (string, bool, error) {
	if err := rejectSymlinkDir(bundleDir); err != nil {
		return "", false, err
	}
	ptrPath := filepath.Join(bundleDir, bundleCurrentFile)
	ptrInfo, ptrStatErr := os.Lstat(ptrPath)
	if ptrStatErr == nil {
		if ptrInfo.Mode()&os.ModeSymlink != 0 {
			return "", false, clierror.New("SW_BUNDLE_POINTER_INVALID", fmt.Sprintf("%s must not be a symlink", ptrPath))
		}
		raw, err := os.ReadFile(ptrPath) // #nosec G304 -- bundle .current pointer inside validated bundleDir.
		if err != nil {
			return "", false, clierror.New("SW_BUNDLE_POINTER_INVALID", fmt.Sprintf("read %s", ptrPath)).WithCause(err)
		}
		ptr := strings.TrimSpace(string(raw))
		if !isDigestDirName(ptr) {
			return "", false, clierror.New("SW_BUNDLE_POINTER_INVALID", fmt.Sprintf("%s contains invalid generation pointer %q", ptrPath, ptr))
		}
		candidate := filepath.Join(bundleDir, ptr)
		if err := rejectSymlinkDir(candidate); err != nil {
			return "", false, clierror.New("SW_BUNDLE_POINTER_INVALID", err.Error()).WithCause(err)
		}
		if !dirExists(candidate) {
			return "", false, clierror.New("SW_BUNDLE_POINTER_INVALID", fmt.Sprintf("%s points to missing generation %q", ptrPath, ptr))
		}
		return candidate, true, nil
	}
	if !errors.Is(ptrStatErr, os.ErrNotExist) {
		return "", false, clierror.New("SW_BUNDLE_POINTER_INVALID", fmt.Sprintf("stat %s", ptrPath)).WithCause(ptrStatErr)
	}
	if hasDigestSubdirs(bundleDir) {
		return "", false, clierror.New("SW_BUNDLE_POINTER_INVALID", fmt.Sprintf("%s has content-addressed generations but is missing %s", bundleDir, bundleCurrentFile))
	}
	if fileExists(filepath.Join(bundleDir, "manifest.json")) {
		return bundleDir, true, nil
	}
	return bundleDir, false, nil
}

// resolveActiveBundleDir resolves <bundleDir> to its active generation payload
// directory: <bundleDir>/<hex> when .current points to a valid content-addressed
// generation directory, or flat <bundleDir> for legacy layouts. Returns (_, false)
// when absent or when a CAS pointer is missing/invalid.
func resolveActiveBundleDir(bundleDir string) (string, bool) {
	resolved, ok, err := resolveActiveBundleDirChecked(bundleDir)
	if err != nil || !ok {
		return bundleDir, false
	}
	return resolved, true
}

func flockPath(lockPath string) (func(), error) {
	parent := filepath.Dir(lockPath)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return nil, clierror.New("SW_BUNDLE_WRITE_FAILED", fmt.Sprintf("create %s", parent)).WithCause(err)
	}
	info, err := os.Lstat(lockPath)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("refusing symlink lock file %s", lockPath))
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- advisory flock file.
	if err != nil {
		return nil, clierror.New("SW_BUNDLE_WRITE_FAILED", fmt.Sprintf("open %s", lockPath)).WithCause(err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, clierror.New("SW_BUNDLE_WRITE_FAILED", fmt.Sprintf("lock %s", lockPath)).WithCause(err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// lockBundleDir takes an exclusive cross-process advisory flock on <bundleDir>/.lock.
// The lock file is kept on disk so subsequent lockers always synchronize on the same inode.
func lockBundleDir(bundleDir string) (func(), error) {
	if err := rejectSymlinkDir(bundleDir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		return nil, clierror.New("SW_BUNDLE_WRITE_FAILED", fmt.Sprintf("create %s", bundleDir)).WithCause(err)
	}
	return flockPath(filepath.Join(bundleDir, bundleLockFile))
}

// lockBundlesLockFile takes an exclusive cross-process advisory flock on <lockPath>.lock
// to serialize read-modify-write updates to the shared bundles.lock file across processes.
func lockBundlesLockFile(lockPath string) (func(), error) {
	return flockPath(lockPath + ".lock")
}

// readBundleClass loads a class promotion record for genDigest from the writable
// sidecar store (.classes/<hex>.json -> active/class.json -> root/class.json -> .classes/latest.json).
func readBundleClass(bundleDir, genDigest string) (bundleClassRecord, bool) {
	var candidates []string
	if hexPart, err := generationDigestHex(genDigest); err == nil {
		candidates = append(candidates, filepath.Join(bundleDir, bundleClassesDir, hexPart+".json"))
	}
	if activeDir, ok := resolveActiveBundleDir(bundleDir); ok && activeDir != bundleDir {
		candidates = append(candidates, filepath.Join(activeDir, bundleClassFile))
	}
	candidates = append(candidates,
		filepath.Join(bundleDir, bundleClassFile),
		filepath.Join(bundleDir, bundleClassesDir, bundleClassLatest),
	)
	for _, p := range candidates {
		raw, err := os.ReadFile(p) // #nosec G304 -- bundle class promotion record.
		if err != nil {
			continue
		}
		var rec bundleClassRecord
		if json.Unmarshal(raw, &rec) == nil && rec.Generation == genDigest && rec.Class != "" {
			return rec, true
		}
	}
	return bundleClassRecord{}, false
}

// writeBundleClassSidecar atomically writes the mutable class promotion record
// outside the immutable generation payload directory, matching Rust daemon/extensions/src/class.rs.
func writeBundleClassSidecar(bundleDir, genDigest string, rec bundleClassRecord) error {
	hexPart, err := generationDigestHex(genDigest)
	if err != nil {
		return err
	}
	cleanBundle := filepath.Clean(bundleDir)
	if err := rejectSymlinkDir(cleanBundle); err != nil {
		return err
	}
	classesDir := filepath.Join(cleanBundle, bundleClassesDir)
	rel, relErr := filepath.Rel(cleanBundle, classesDir)
	if relErr != nil || rel != bundleClassesDir {
		return clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("sidecar directory %q escapes bundle %q", classesDir, cleanBundle))
	}
	if err := rejectSymlinkDir(classesDir); err != nil {
		return err
	}
	bytes, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	bytes = append(bytes, '\n')
	if err := os.MkdirAll(classesDir, 0o750); err != nil {
		return err
	}
	if err := rejectSymlinkDir(classesDir); err != nil {
		return err
	}
	genSidecar := filepath.Join(classesDir, hexPart+".json")
	latestSidecar := filepath.Join(classesDir, bundleClassLatest)
	if err := rejectSymlinkFile(genSidecar); err != nil {
		return err
	}
	if err := rejectSymlinkFile(latestSidecar); err != nil {
		return err
	}
	if err := atomicfile.Write(genSidecar, bytes, 0o600, 0o750); err != nil {
		return err
	}
	return atomicfile.Write(latestSidecar, bytes, 0o600, 0o750)
}

func payloadModeFor(name, exeName string, requested os.FileMode) os.FileMode {
	if name == exeName || requested&0o111 != 0 {
		return 0o555
	}
	return 0o444
}

func removeDirForce(path string) {
	// Generation directories are kept at mode 0750 (only payload files inside are 0555/0444),
	// so POSIX RemoveAll unlinks them cleanly without traversing symlinks.
	_ = os.RemoveAll(path) // #nosec G703 -- bundle generation or staging directory under operator bundles root.
}

// renameBundleDir atomically renames a staged directory whose files were written through
// atomicfile.Write, then best-effort syncs the parent directory.
func renameBundleDir(from, to string) error {
	if err := os.Rename(from, to); err != nil { //nolint:forbidigo // ok(files): atomic directory swap over atomicfile-synced bundle files
		return err
	}
	if dir, err := os.Open(filepath.Dir(to)); err == nil { // #nosec G304 -- parent directory of destination path.
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// writeImmutablePayloadDir stages files into dir with read-only payload modes
// (0555 executable, 0444 non-executable) and leaves dir at 0750.
func writeImmutablePayloadDir(dir, exeName string, files map[string]bundleFileSpec) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for name := range files {
		if name == bundleClassFile {
			continue
		}
		if err := validateExecutableName(name); err != nil {
			return err
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		spec := files[name]
		dst := filepath.Join(dir, name)
		mode := payloadModeFor(name, exeName, spec.mode)
		// Write via atomicfile with writable temp mode, then chmod read-only before rename/commit.
		if err := atomicfile.Write(dst, spec.data, 0o600, 0o750); err != nil {
			return err
		}
		if err := os.Chmod(dst, mode); err != nil {
			return err
		}
	}
	return nil
}

// cleanLegacyFlatRootFiles removes ONLY known flat bundle payload files left by pre-CAS
// installs after migrating to <bundleDir>/<sha256>/. It never touches dot-prefixed entries,
// directories, symlinks, or unknown top-level files.
func cleanLegacyFlatRootFiles(bundleDir string, knownExeNames ...string) {
	allow := map[string]bool{
		"manifest.json":      true,
		"schemas.json":       true,
		"install.json":       true,
		bundleSignature:      true,
		conformanceFile:      true,
		bundleConformanceSig: true,
		bundleClassFile:      true,
	}
	for _, exe := range knownExeNames {
		if validateExecutableName(exe) == nil {
			allow[exe] = true
		}
	}
	for name := range allow {
		path := filepath.Join(bundleDir, name)
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		_ = os.Remove(path) // #nosec G703 -- allowlisted legacy bundle payload file inside validated bundleDir.
	}
}

// commitContentAddressedBundle atomically publishes files into <bundleDir>/<digestHex>/
// with read-only payload permissions (0555/0444), preserves any sibling digest directories
// (so sibling Context pins are never wiped), optionally updates .previous/, and swaps .current.
// Uses `.<digestHex>.tmp` / `.<digestHex>.old` matching Rust sw-extensions recovery.
// Caller must hold both bundlesLockMu and lockBundleDir(bundleDir).
func commitContentAddressedBundle(
	bundleDir, bundleID, genDigest, exeName string,
	files map[string]bundleFileSpec,
	preservePrevious bool,
) (bool, error) {
	if err := validateBundleID(bundleID); err != nil {
		return false, err
	}
	if err := validateExecutableName(exeName); err != nil {
		return false, err
	}
	if err := rejectSymlinkDir(bundleDir); err != nil {
		return false, err
	}
	digestHex, err := generationDigestHex(genDigest)
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		return false, err
	}

	activeDir, hasActive, activeErr := resolveActiveBundleDirChecked(bundleDir)
	if activeErr != nil {
		return false, activeErr
	}
	var activeGen string
	var activeExe string
	activePayloadIntact := false
	if hasActive {
		if meta, metaErr := readInstalledMetadataFromDir(activeDir, bundleID); metaErr == nil {
			activeExe = meta.Executable
			if existing, readErr := lockedBundleFromPayloadDir(activeDir, bundleID, "", ""); readErr == nil {
				activeGen = existing.BundleGeneration
				if meta.ExecutableSHA256 != "" {
					if actualSum, sumErr := sha256File(filepath.Join(activeDir, meta.Executable)); sumErr == nil && actualSum == meta.ExecutableSHA256 {
						activePayloadIntact = true
					}
				}
			}
		}
	}

	prevDir := filepath.Join(bundleDir, bundlePreviousDir)
	prevNext := filepath.Join(bundleDir, ".previous.next")
	prevOld := filepath.Join(bundleDir, ".previous.old")
	stagedPrev := false
	previousPreserved := false

	sameActiveGen := (activeGen != "" && activeGen == genDigest) ||
		(hasActive && activeDir != bundleDir && filepath.Base(activeDir) == digestHex)

	if preservePrevious && hasActive {
		if sameActiveGen || !activePayloadIntact {
			// Reapplying the same active generation OR repairing a damaged active payload
			// keeps any existing valid .previous rollback intact (never copies damaged bytes over .previous).
			if fileExists(filepath.Join(prevDir, "manifest.json")) {
				previousPreserved = true
			}
		} else {
			priorFiles, readErr := readNonDotBundleFiles(activeDir)
			if readErr != nil {
				return false, readErr
			}
			removeDirForce(prevNext)
			if err := writeImmutablePayloadDir(prevNext, activeExe, priorFiles); err != nil {
				removeDirForce(prevNext)
				return false, err
			}
			// If migrating from a legacy flat root, also preserve the old generation under
			// its own content-addressed directory so any Context pinned to it keeps working.
			if activeDir == bundleDir && activeGen != "" {
				if oldHex, hexErr := generationDigestHex(activeGen); hexErr == nil && oldHex != digestHex {
					oldGenDir := filepath.Join(bundleDir, oldHex)
					if !fileExists(filepath.Join(oldGenDir, "manifest.json")) {
						oldTmp := filepath.Join(bundleDir, fmt.Sprintf(".%s.tmp", oldHex))
						removeDirForce(oldTmp)
						if err := writeImmutablePayloadDir(oldTmp, activeExe, priorFiles); err == nil {
							_ = renameBundleDir(oldTmp, oldGenDir)
						} else {
							removeDirForce(oldTmp)
						}
					}
				}
			}
			stagedPrev = true
			previousPreserved = true
		}
	}

	// Stage new generation under `.<digestHex>.tmp` (matching Rust installed.rs crash cleanup).
	tmpDir := filepath.Join(bundleDir, fmt.Sprintf(".%s.tmp", digestHex))
	removeDirForce(tmpDir)
	if err := writeImmutablePayloadDir(tmpDir, exeName, files); err != nil {
		removeDirForce(tmpDir)
		if stagedPrev {
			removeDirForce(prevNext)
		}
		return false, err
	}

	// Rotate .previous if staged.
	hadPrevOld := false
	if stagedPrev {
		removeDirForce(prevOld)
		if _, statErr := os.Lstat(prevDir); statErr == nil {
			if err := renameBundleDir(prevDir, prevOld); err != nil {
				removeDirForce(tmpDir)
				removeDirForce(prevNext)
				return false, err
			}
			hadPrevOld = true
		}
		if err := renameBundleDir(prevNext, prevDir); err != nil {
			if hadPrevOld {
				_ = renameBundleDir(prevOld, prevDir)
			}
			removeDirForce(tmpDir)
			removeDirForce(prevNext)
			return false, err
		}
	}

	// Atomically install tmpDir -> <bundleDir>/<digestHex> using `.<digestHex>.old`
	// so Rust `recover_interrupted_swap` can always restore on mid-swap crash.
	targetDir := filepath.Join(bundleDir, digestHex)
	targetOld := filepath.Join(bundleDir, fmt.Sprintf(".%s.old", digestHex))
	replacedTarget := false
	if _, statErr := os.Lstat(targetDir); statErr == nil {
		removeDirForce(targetOld)
		if err := renameBundleDir(targetDir, targetOld); err != nil {
			removeDirForce(tmpDir)
			if stagedPrev {
				removeDirForce(prevDir)
				if hadPrevOld {
					_ = renameBundleDir(prevOld, prevDir)
				}
			}
			return false, err
		}
		replacedTarget = true
	}
	if err := renameBundleDir(tmpDir, targetDir); err != nil {
		if replacedTarget {
			_ = renameBundleDir(targetOld, targetDir)
		}
		removeDirForce(tmpDir)
		if stagedPrev {
			removeDirForce(prevDir)
			if hadPrevOld {
				_ = renameBundleDir(prevOld, prevDir)
			}
		}
		return false, err
	}

	// Atomically swap .current pointer.
	if err := atomicfile.Write(filepath.Join(bundleDir, bundleCurrentFile), []byte(digestHex), 0o600, 0o750); err != nil {
		if replacedTarget {
			removeDirForce(targetDir)
			_ = renameBundleDir(targetOld, targetDir)
		} else {
			removeDirForce(targetDir)
		}
		if stagedPrev {
			removeDirForce(prevDir)
			if hadPrevOld {
				_ = renameBundleDir(prevOld, prevDir)
			}
		}
		return false, err
	}

	if replacedTarget {
		removeDirForce(targetOld)
	}
	if hadPrevOld {
		removeDirForce(prevOld)
	}
	if hasActive && activeDir == bundleDir {
		cleanLegacyFlatRootFiles(bundleDir, activeExe)
	}
	return previousPreserved, nil
}
