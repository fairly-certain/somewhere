package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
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

func dirExists(path string) bool {
	info, err := os.Lstat(path) // #nosec G703 -- caller validates path before lstat.
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir()
}

// isActiveBundleDirIntact verifies via os.OpenRoot that an active or retained bundle payload
// directory has intact install.json (matching meta), manifest.json, schemas.json, executable
// bytes with execute bits matching install.json's sha256 and expectedGen, and (when
// signed/untrusted) a cryptographically valid bundle.sig verified against signersPath, so a
// damaged payload never clobbers .previous or passes flat-migration retention checks.
func isActiveBundleDirIntact(ctx context.Context, activeDir, bundleID, expectedGen string, meta installedBundleMetadata, requireSig bool, signersPath string) bool {
	if validateExecutableName(meta.Executable) != nil || strings.TrimSpace(meta.ExecutableSHA256) == "" {
		return false
	}
	root, err := os.OpenRoot(activeDir)
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	installBytes, err := root.ReadFile("install.json")
	if err != nil {
		return false
	}
	var dirInstall bundleInstallRecord
	if err := json.Unmarshal(installBytes, &dirInstall); err != nil {
		return false
	}
	if dirInstall.Executable != meta.Executable ||
		!strings.EqualFold(strings.TrimSpace(dirInstall.ExecutableSHA256), strings.TrimSpace(meta.ExecutableSHA256)) {
		return false
	}
	if strings.TrimSpace(meta.Signer) != "" && strings.TrimSpace(dirInstall.Signer) != strings.TrimSpace(meta.Signer) {
		return false
	}
	manifestBytes, err := root.ReadFile("manifest.json")
	if err != nil {
		return false
	}
	var manifest struct {
		Bundle string `json:"bundle"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || manifest.Bundle != bundleID {
		return false
	}
	schemasBytes, err := root.ReadFile("schemas.json")
	if err != nil || !json.Valid(schemasBytes) {
		return false
	}
	exeInfo, err := root.Stat(meta.Executable)
	if err != nil || !exeInfo.Mode().IsRegular() || exeInfo.Mode()&0o111 == 0 {
		return false
	}
	exeBytes, err := root.ReadFile(meta.Executable)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(exeBytes)
	actualHex := hex.EncodeToString(sum[:])
	if actualHex != strings.ToLower(strings.TrimSpace(meta.ExecutableSHA256)) {
		return false
	}
	if strings.TrimSpace(expectedGen) != "" {
		manifestDigest, digErr := kernel.DigestOf(json.RawMessage(manifestBytes))
		if digErr != nil {
			return false
		}
		actualGen, genErr := computeBundleGeneration(string(manifestDigest), actualHex)
		if genErr != nil || actualGen != expectedGen {
			return false
		}
	}
	if requireSig {
		sigBytes, sigErr := root.ReadFile(bundleSignature)
		if sigErr != nil || len(strings.TrimSpace(string(sigBytes))) == 0 {
			return false
		}
		if strings.TrimSpace(signersPath) == "" {
			return false
		}
		stmt, stmtErr := bundleStatement(manifestBytes, schemasBytes, actualHex)
		if stmtErr != nil {
			return false
		}
		principal, verErr := verifyBundleBytes(ctx, activeDir, sigBytes, signersPath, stmt)
		if verErr != nil {
			return false
		}
		if meta.Signer != "" && principal != meta.Signer {
			return false
		}
	}
	return true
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
// online swd upgrades (`paths.state/bundles`) and offline CLI publishes, matching
// `swd::serve::Paths::of` exactly (never inferring state from a relocated socket path):
//   - Beside an explicit store DB (`daemon.store` or `SW_STORE`, matching `swd --store`),
//   - Under an explicit state dir (`daemon.stateDir` or `SW_STATE_DIR`),
//   - Otherwise `$HOME/.local/state/somewhere/bundles`.
func canonicalBundlesRoot(_ *globalOptions, daemon daemonPaths) (string, error) {
	if store := firstNonEmpty(daemon.store, os.Getenv("SW_STORE")); store != "" {
		return filepath.Join(filepath.Dir(store), "bundles"), nil
	}
	if state := firstNonEmpty(daemon.stateDir, os.Getenv("SW_STATE_DIR")); state != "" {
		return filepath.Join(state, "bundles"), nil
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
	if fileExists(filepath.Join(bundleDir, "manifest.json")) {
		return bundleDir, true, nil
	}
	if hasDigestSubdirs(bundleDir) {
		return "", false, clierror.New("SW_BUNDLE_POINTER_INVALID", fmt.Sprintf("%s has content-addressed generations but is missing %s", bundleDir, bundleCurrentFile))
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

// openBundleClassesDirFD opens <storeDir>/<bundleBase>/.classes step-by-step using
// fd-anchored O_DIRECTORY|O_NOFOLLOW opens so neither bundleBase nor .classes can be
// redirected via any symlink (including relative symlinks inside the store directory).
func openBundleClassesDirFD(bundleDir string, create bool) (int, error) {
	cleanBundle := filepath.Clean(bundleDir)
	bundleBase := filepath.Base(cleanBundle)
	if err := validateBundleID(bundleBase); err != nil {
		return -1, err
	}
	storeFD, err := unix.Open(filepath.Dir(cleanBundle), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer func() { _ = unix.Close(storeFD) }()

	bundleFD, err := unix.Openat(storeFD, bundleBase, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return -1, clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("refusing symlink or non-directory bundle path %s", cleanBundle)).WithCause(err)
		}
		return -1, err
	}
	defer func() { _ = unix.Close(bundleFD) }()

	if create {
		if mkErr := unix.Mkdirat(bundleFD, bundleClassesDir, 0o750); mkErr != nil && !errors.Is(mkErr, syscall.EEXIST) {
			return -1, mkErr
		}
	}
	classesFD, err := unix.Openat(bundleFD, bundleClassesDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return -1, clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("bundle path %q must be a real directory, not a symlink", filepath.Join(cleanBundle, bundleClassesDir))).WithCause(err)
		}
		return -1, err
	}
	return classesFD, nil
}

func writeFileAtomicAtDirFD(dirFD int, name string, data []byte, perm uint32) error {
	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return err
	}
	tmpName := fmt.Sprintf(".%s.tmp.%s", name, hex.EncodeToString(randBuf[:]))
	fd, err := unix.Openat(dirFD, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, perm)
	if err != nil {
		return err
	}
	cleanup := func() {
		_ = unix.Unlinkat(dirFD, tmpName, 0)
	}
	f := os.NewFile(uintptr(fd), tmpName)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	if err := unix.Renameat(dirFD, tmpName, dirFD, name); err != nil {
		cleanup()
		return err
	}
	_ = unix.Fsync(dirFD)
	return nil
}

// writeBundleClassSidecar atomically writes the mutable class promotion record
// outside the immutable generation payload directory using fd-anchored O_DIRECTORY|O_NOFOLLOW
// opens (zero pathname TOCTOU and immune to relative symlinks within the store).
func writeBundleClassSidecar(bundleDir, genDigest string, rec bundleClassRecord) error {
	hexPart, err := generationDigestHex(genDigest)
	if err != nil {
		return err
	}
	bytes, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	bytes = append(bytes, '\n')
	classesFD, err := openBundleClassesDirFD(bundleDir, true)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(classesFD) }()
	if err := writeFileAtomicAtDirFD(classesFD, hexPart+".json", bytes, 0o600); err != nil {
		return err
	}
	return writeFileAtomicAtDirFD(classesFD, bundleClassLatest, bytes, 0o600)
}

// clearBundleClassSidecar removes any surviving authoritative class sidecar for genDigest
// (and latest.json) when host config downgrades a bundle out of trusted tier.
func clearBundleClassSidecar(bundleDir, genDigest string) error {
	hexPart, err := generationDigestHex(genDigest)
	if err != nil {
		return err
	}
	classesFD, err := openBundleClassesDirFD(bundleDir, false)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = unix.Close(classesFD) }()
	for _, name := range []string{hexPart + ".json", bundleClassLatest} {
		if err := unix.Unlinkat(classesFD, name, 0); err != nil && !errors.Is(err, syscall.ENOENT) {
			return err
		}
	}
	_ = unix.Fsync(classesFD)
	return nil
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
	// #nosec G703 -- validated bundle generation paths under bundlesRoot.
	if err := os.Rename(from, to); err != nil { //nolint:forbidigo // ok(files): atomic directory swap over atomicfile-synced bundle files
		return err
	}
	if dir, err := os.Open(filepath.Dir(to)); err == nil { // #nosec G304,G703 -- parent directory of validated bundle destination path.
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// writeImmutablePayloadDir stages files into dir with read-only payload modes
// (0555 executable, 0444 non-executable) and leaves dir at 0750.
func writeImmutablePayloadDir(dir, exeName string, files map[string]bundleFileSpec) error {
	if err := os.MkdirAll(dir, 0o750); err != nil { // #nosec G703 -- caller validates bundle staging path containment.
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
		if err := os.Chmod(dst, mode); err != nil { // #nosec G703 -- name validated by validateExecutableName under dir.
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
	return commitContentAddressedBundleWithSigners(
		context.Background(),
		"",
		bundleDir,
		bundleID,
		genDigest,
		exeName,
		files,
		preservePrevious,
	)
}

func commitContentAddressedBundleWithSigners(
	ctx context.Context,
	signersPath, bundleDir, bundleID, genDigest, exeName string,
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
	if err := updater.CheckBundleNotQuarantined(bundleDir, genDigest); err != nil {
		return false, err
	}

	activeDir, hasActive, activeErr := resolveActiveBundleDirChecked(bundleDir)
	if activeErr != nil {
		return false, activeErr
	}
	var activeGen string
	var activeExe string
	activePayloadIntact := false
	var activeMeta installedBundleMetadata
	var activeRequireSig bool
	if hasActive {
		if meta, metaErr := readInstalledMetadataFromDir(activeDir, bundleID); metaErr == nil {
			activeMeta = meta
			activeExe = meta.Executable
			if existing, readErr := lockedBundleFromPayloadDir(activeDir, bundleID, "", ""); readErr == nil {
				activeGen = existing.BundleGeneration
				expectedActiveGen := activeGen
				if activeDir != bundleDir {
					// Content-addressed active dir MUST match the digest named by .current,
					// not merely be self-consistent under a mismatched directory name.
					expectedActiveGen = "sha256:" + filepath.Base(activeDir)
				}
				activeRequireSig = strings.TrimSpace(meta.Signer) != "" || meta.Trust == "untrusted"
				activePayloadIntact = isActiveBundleDirIntact(ctx, activeDir, bundleID, expectedActiveGen, meta, activeRequireSig, signersPath)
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
					if !isActiveBundleDirIntact(ctx, oldGenDir, bundleID, activeGen, activeMeta, activeRequireSig, signersPath) {
						oldTmp := filepath.Join(bundleDir, fmt.Sprintf(".%s.tmp", oldHex))
						removeDirForce(oldTmp)
						if err := writeImmutablePayloadDir(oldTmp, activeExe, priorFiles); err != nil {
							removeDirForce(oldTmp)
							removeDirForce(prevNext)
							return false, err
						}
						removeDirForce(oldGenDir)
						if err := renameBundleDir(oldTmp, oldGenDir); err != nil {
							removeDirForce(oldTmp)
							removeDirForce(prevNext)
							return false, err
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

	// Pre-flip clean-env hello digest parity gate: spawn the staged binary with minimal
	// environment (CleanEnv=true, PATH=/usr/bin:/bin) and confirm exact RFC 8785 manifest
	// SHA-256 parity and protocol compatibility BEFORE rotating .previous or moving .current.
	manifestBytes := files["manifest.json"].data
	if len(manifestBytes) == 0 {
		removeDirForce(tmpDir)
		if stagedPrev {
			removeDirForce(prevNext)
		}
		return false, clierror.New("SW_EXTENSION_HELLO", "staged bundle is missing manifest.json")
	}
	manifestDigest, digErr := kernel.DigestOf(json.RawMessage(manifestBytes))
	if digErr != nil {
		removeDirForce(tmpDir)
		if stagedPrev {
			removeDirForce(prevNext)
		}
		return false, clierror.New("SW_EXTENSION_HELLO", "cannot digest staged manifest.json").WithCause(digErr)
	}
	preHelloHashes, snapErr := updater.SnapshotBundleDir(tmpDir)
	if snapErr != nil {
		removeDirForce(tmpDir)
		if stagedPrev {
			removeDirForce(prevNext)
		}
		return false, snapErr
	}
	if helloErr := updater.VerifyBundleHello(ctx, bundleHelloRunner, filepath.Join(tmpDir, exeName), manifestBytes, string(manifestDigest)); helloErr != nil {
		removeDirForce(tmpDir)
		if stagedPrev {
			removeDirForce(prevNext)
		}
		return false, helloErr
	}
	if revalErr := updater.VerifyBundleDirSnapshot(tmpDir, preHelloHashes); revalErr != nil {
		removeDirForce(tmpDir)
		if stagedPrev {
			removeDirForce(prevNext)
		}
		return false, revalErr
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
	if _, statErr := os.Lstat(targetDir); statErr == nil { // #nosec G703 -- digestHex validated 64-hex under validated bundleDir.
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
