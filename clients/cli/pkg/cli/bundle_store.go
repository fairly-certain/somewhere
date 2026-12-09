package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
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

var bundleStageSeq atomic.Uint64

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

func generationDigestHex(genDigest string) (string, error) {
	hexPart := strings.TrimPrefix(strings.TrimSpace(genDigest), "sha256:")
	if !isLowerHex64(hexPart) {
		return "", clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("invalid generation digest %q", genDigest))
	}
	return hexPart, nil
}

// resolveActiveBundleDir resolves <bundleDir> to its active generation payload
// directory: <bundleDir>/<hex> when .current points to a valid content-addressed
// generation directory, or flat <bundleDir> for legacy layouts.
func resolveActiveBundleDir(bundleDir string) (string, bool) {
	if raw, err := os.ReadFile(filepath.Join(bundleDir, bundleCurrentFile)); err == nil { // #nosec G304 -- bundle .current pointer beside config.
		ptr := strings.TrimSpace(string(raw))
		if isDigestDirName(ptr) {
			candidate := filepath.Join(bundleDir, ptr)
			if fileExists(filepath.Join(candidate, "manifest.json")) {
				return candidate, true
			}
		}
	}
	if fileExists(filepath.Join(bundleDir, "manifest.json")) {
		return bundleDir, true
	}
	return bundleDir, false
}

// lockBundleDir takes an exclusive cross-process advisory flock on <bundleDir>/.lock.
// The lock file is kept on disk so subsequent lockers always synchronize on the same inode.
func lockBundleDir(bundleDir string) (func(), error) {
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		return nil, clierror.New("SW_BUNDLE_WRITE_FAILED", fmt.Sprintf("create %s", bundleDir)).WithCause(err)
	}
	lockPath := filepath.Join(bundleDir, bundleLockFile)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- bundle directory lock file.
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
	bytes, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	bytes = append(bytes, '\n')
	classesDir := filepath.Join(bundleDir, bundleClassesDir)
	if err := os.MkdirAll(classesDir, 0o750); err != nil {
		return err
	}
	if err := atomicfile.Write(filepath.Join(classesDir, hexPart+".json"), bytes, 0o600, 0o750); err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(classesDir, bundleClassLatest), bytes, 0o600, 0o750)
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

// cleanLegacyFlatRootFiles removes only flat top-level bundle files left by pre-CAS installs.
// It NEVER touches dot-prefixed entries (.current, .previous, .classes, .lock) or any
// subdirectories (preserving all sibling <sha256> generation directories).
func cleanLegacyFlatRootFiles(bundleDir string) {
	entries, err := os.ReadDir(bundleDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || entry.IsDir() || name != filepath.Base(name) {
			continue
		}
		_ = os.Remove(filepath.Join(bundleDir, name)) // #nosec G703 -- validated single-segment file entry inside bundleDir.
	}
}

// commitContentAddressedBundle atomically publishes files into <bundleDir>/<digestHex>/
// with read-only payload permissions (0555/0444), preserves any sibling digest directories
// (so sibling Context pins are never wiped), optionally updates .previous/, and swaps .current.
// Caller must hold both bundlesLockMu and lockBundleDir(bundleDir).
func commitContentAddressedBundle(
	bundleDir, bundleID, genDigest, exeName string,
	files map[string]bundleFileSpec,
	preservePrevious bool,
) (bool, error) {
	digestHex, err := generationDigestHex(genDigest)
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		return false, err
	}

	activeDir, hasActive := resolveActiveBundleDir(bundleDir)
	var activeGen string
	var activeExe string
	if hasActive {
		if existing, readErr := lockedBundleFromPayloadDir(activeDir, bundleID, "", ""); readErr == nil {
			activeGen = existing.BundleGeneration
		}
		if meta, metaErr := readInstalledMetadataFromDir(activeDir, bundleID); metaErr == nil {
			activeExe = meta.Executable
		}
	}

	prevDir := filepath.Join(bundleDir, bundlePreviousDir)
	prevNext := filepath.Join(bundleDir, ".previous.next")
	prevOld := filepath.Join(bundleDir, ".previous.old")
	stagedPrev := false
	previousPreserved := false

	if preservePrevious && hasActive {
		if activeGen != "" && activeGen == genDigest {
			// Reapplying the same active generation keeps existing .previous intact.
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
						oldTmp := filepath.Join(bundleDir, fmt.Sprintf(".%s.migrate.%d", oldHex, os.Getpid()))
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

	// Stage new generation in a sibling temp directory so target stays untouched on error.
	seq := bundleStageSeq.Add(1)
	tmpDir := filepath.Join(bundleDir, fmt.Sprintf(".%s.tmp.%d.%d", digestHex, os.Getpid(), seq))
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

	// Atomically install tmpDir -> <bundleDir>/<digestHex>.
	targetDir := filepath.Join(bundleDir, digestHex)
	targetOld := filepath.Join(bundleDir, fmt.Sprintf(".%s.old.%d.%d", digestHex, os.Getpid(), seq))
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
	cleanLegacyFlatRootFiles(bundleDir)
	return previousPreserved, nil
}
