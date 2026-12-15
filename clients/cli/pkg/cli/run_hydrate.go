package cli

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// syncArtifactDirFn syncs an artifact's parent directory inside *os.Root after atomic rename.
// Tests may override this seam to exercise post-rename directory sync failure reporting.
var syncArtifactDirFn = func(root *os.Root, parentRel string) error {
	target := parentRel
	if target == "" {
		target = "."
	}
	dir, err := root.Open(target)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

// checkArtifactPathComponentsNoSymlinks walks every existing component of rel
// under absBase with os.Lstat and fails closed on any symlinked parent or target,
// non-directory parent, or non-regular existing final target.
func checkArtifactPathComponentsNoSymlinks(absBase, rel string) error {
	parts := strings.Split(rel, "/")
	cur := absBase
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("cannot inspect artifact path %q: %v", rel, err)).WithCause(err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("refusing symlinked path component in artifact %q", rel))
		}
		if i < len(parts)-1 {
			if !info.IsDir() {
				return clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("artifact parent path for %q is not a directory", rel))
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("declared artifact %q must be a regular file", rel))
		}
	}
	return nil
}

// materializeVerifiedArtifactInRoot decodes content_base64, verifies its SHA-256
// BEFORE touching disk, and writes it atomically inside root via *os.Root.
func materializeVerifiedArtifactInRoot(root *os.Root, rel string, rec reportedArtifactRecord) error {
	decoded, err := base64.StdEncoding.DecodeString(rec.contentBase64)
	if err != nil {
		return clierror.New("SW_RUN_ARTIFACT_INVALID", fmt.Sprintf("artifact %q carries invalid base64 content: %v", rel, err)).WithCause(err)
	}
	sum := sha256.Sum256(decoded)
	got := hex.EncodeToString(sum[:])
	if got != rec.sha256Hex {
		return clierror.New("SW_RUN_ARTIFACT_DIGEST", fmt.Sprintf("artifact %q SHA-256 mismatch before write: got %s, want %s", rel, got, rec.sha256Hex))
	}

	relNative := filepath.FromSlash(rel)
	if info, statErr := root.Lstat(relNative); statErr == nil && !info.Mode().IsRegular() {
		return clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("refusing to overwrite non-regular artifact target %q", rel))
	}
	parentRel := filepath.Dir(relNative)
	if parentRel != "." && parentRel != "" {
		if err := root.MkdirAll(parentRel, 0o700); err != nil {
			return clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("cannot create artifact parent directory for %q: %v", rel, err)).WithCause(err)
		}
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("failed generating temp artifact name for %q: %v", rel, err)).WithCause(err)
	}
	tmpName := ".forge-art-" + hex.EncodeToString(rnd[:]) + ".tmp"
	tmpRel := tmpName
	if parentRel != "." && parentRel != "" {
		tmpRel = filepath.Join(parentRel, tmpName)
	}
	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("failed staging verified artifact %q: %v", rel, err)).WithCause(err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = root.Remove(tmpRel)
		}
	}()
	if _, err := f.Write(decoded); err != nil {
		_ = f.Close()
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("failed writing verified artifact %q: %v", rel, err)).WithCause(err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("failed syncing verified artifact %q: %v", rel, err)).WithCause(err)
	}
	if err := f.Close(); err != nil {
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("failed closing verified artifact %q: %v", rel, err)).WithCause(err)
	}
	if err := root.Rename(tmpRel, relNative); err != nil {
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("failed committing verified artifact %q: %v", rel, err)).WithCause(err)
	}
	cleanupTmp = false
	if err := syncArtifactDirFn(root, parentRel); err != nil {
		return clierror.New("SW_RUN_ARTIFACT_SYNC", fmt.Sprintf("artifact %q was renamed into place but parent directory sync failed; inspect before retrying: %v", rel, err)).WithCause(err)
	}
	return nil
}

// materializeStreamedArtifactInRoot streams one durable offload artefact into
// private sibling staging inside *os.Root, verifies its exact byte count (when
// reported) and SHA-256 while streaming, syncs it, and atomically publishes it.
// On any error or mismatch, staging is deleted and any existing target is untouched.
func materializeStreamedArtifactInRoot(root *os.Root, rel string, rec reportedArtifactRecord, stream io.Reader) error {
	relNative := filepath.FromSlash(rel)
	if info, statErr := root.Lstat(relNative); statErr == nil && !info.Mode().IsRegular() {
		return clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("refusing to overwrite non-regular artifact target %q", rel))
	}
	parentRel := filepath.Dir(relNative)
	if parentRel != "." && parentRel != "" {
		if err := root.MkdirAll(parentRel, 0o700); err != nil {
			return clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("cannot create artifact parent directory for %q: %v", rel, err)).WithCause(err)
		}
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("failed generating temp artifact name for %q: %v", rel, err)).WithCause(err)
	}
	tmpName := ".forge-art-" + hex.EncodeToString(rnd[:]) + ".tmp"
	tmpRel := tmpName
	if parentRel != "." && parentRel != "" {
		tmpRel = filepath.Join(parentRel, tmpName)
	}
	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("failed staging verified artifact %q: %v", rel, err)).WithCause(err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = root.Remove(tmpRel)
		}
	}()

	if !rec.hasSize || rec.sizeBytes < 0 || rec.sizeBytes == math.MaxInt64 {
		_ = f.Close()
		return clierror.New("SW_RUN_ARTIFACT_INVALID", fmt.Sprintf("durable artifact %q is missing a valid bounded size_bytes", rel))
	}
	hasher := sha256.New()
	reader := io.LimitReader(stream, rec.sizeBytes+1)
	written, err := io.Copy(io.MultiWriter(f, hasher), reader)
	if err != nil {
		_ = f.Close()
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("failed streaming verified artifact %q: %v", rel, err)).WithCause(err)
	}
	if written != rec.sizeBytes {
		_ = f.Close()
		return clierror.New("SW_RUN_ARTIFACT_DIGEST", fmt.Sprintf("artifact %q size mismatch: got %d bytes, want %d bytes", rel, written, rec.sizeBytes))
	}
	got := hex.EncodeToString(hasher.Sum(nil))
	if got != rec.sha256Hex {
		_ = f.Close()
		return clierror.New("SW_RUN_ARTIFACT_DIGEST", fmt.Sprintf("artifact %q SHA-256 mismatch before publish: got %s, want %s", rel, got, rec.sha256Hex))
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("failed syncing verified artifact %q: %v", rel, err)).WithCause(err)
	}
	if err := f.Close(); err != nil {
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("failed closing verified artifact %q: %v", rel, err)).WithCause(err)
	}
	if info, statErr := root.Lstat(relNative); statErr == nil && !info.Mode().IsRegular() {
		return clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("refusing to overwrite non-regular artifact target %q", rel))
	}
	if err := root.Rename(tmpRel, relNative); err != nil {
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("failed committing verified artifact %q: %v", rel, err)).WithCause(err)
	}
	cleanupTmp = false
	if err := syncArtifactDirFn(root, parentRel); err != nil {
		return clierror.New("SW_RUN_ARTIFACT_SYNC", fmt.Sprintf("artifact %q was renamed into place but parent directory sync failed; inspect before retrying: %v", rel, err)).WithCause(err)
	}
	return nil
}

// readVerifiedArtifactInRoot opens and hashes a declared artifact strictly within *os.Root
// using nonblocking open (so FIFOs never hang waiting for a writer) and bounded streaming I/O.
func readVerifiedArtifactInRoot(root *os.Root, rel string, hasRec bool, wantHex string) error {
	relNative := filepath.FromSlash(rel)
	f, err := root.OpenFile(relNative, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("declared artifact %q could not be read: %v", rel, err)).WithCause(err)
	}
	defer func() { _ = f.Close() }()
	info, statErr := f.Stat()
	if statErr != nil {
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("declared artifact %q could not be read: %v", rel, statErr)).WithCause(statErr)
	}
	if !info.Mode().IsRegular() {
		return clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("declared artifact %q must be a regular file", rel))
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("declared artifact %q could not be read: %v", rel, err)).WithCause(err)
	}
	got := hex.EncodeToString(hasher.Sum(nil))
	if hasRec && got != wantHex {
		return clierror.New("SW_RUN_ARTIFACT_DIGEST", fmt.Sprintf("artifact %q SHA-256 mismatch: got %s, want %s", rel, got, wantHex))
	}
	return nil
}
