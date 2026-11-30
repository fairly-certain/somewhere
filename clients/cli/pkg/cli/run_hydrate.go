package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// hydrateOperationResult rehydrates a retained parent Operation Result (> 2 KiB)
// from forged's evidence View when the kernel spilled the full output JSON object
// into `op.Result["artifacts"]` and omitted inline fields such as `decision` and
// `output_artifacts`.
func hydrateOperationResult(ctx context.Context, client daemonClient, op contract.Operation) contract.Operation {
	if op.Result == nil {
		return op
	}
	fields := *op.Result
	if _, hasDecision := fields["decision"]; hasDecision {
		return op
	}
	rawArtifacts, ok := fields["artifacts"].([]any)
	if !ok || len(rawArtifacts) == 0 {
		return op
	}
	for i := len(rawArtifacts) - 1; i >= 0; i-- {
		ref, _, _, found := extractArtifactPointer(rawArtifacts[i])
		if !found {
			continue
		}
		obj, err := client.readEvidenceObject(ctx, ref)
		if err != nil || len(obj) == 0 {
			continue
		}
		if isFlightRecorderObject(obj) {
			continue
		}
		merged := make(map[string]any, len(obj)+1)
		maps.Copy(merged, obj)
		if _, hasArts := merged["artifacts"]; !hasArts {
			merged["artifacts"] = rawArtifacts
		}
		op.Result = &merged
		return op
	}
	return op
}

func isFlightRecorderObject(obj map[string]any) bool {
	if _, has := obj["flight_recorder"]; has {
		return true
	}
	if kind, ok := obj["kind"].(string); ok && strings.EqualFold(strings.TrimSpace(kind), "flight_recorder") {
		return true
	}
	return false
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
	return nil
}

// readVerifiedArtifactInRoot opens and hashes a declared artifact strictly within *os.Root.
func readVerifiedArtifactInRoot(root *os.Root, rel string, hasRec bool, wantHex string) error {
	relNative := filepath.FromSlash(rel)
	f, err := root.Open(relNative)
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
	data, err := io.ReadAll(f)
	if err != nil {
		return clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("declared artifact %q could not be read: %v", rel, err)).WithCause(err)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if hasRec && got != wantHex {
		return clierror.New("SW_RUN_ARTIFACT_DIGEST", fmt.Sprintf("artifact %q SHA-256 mismatch: got %s, want %s", rel, got, wantHex))
	}
	return nil
}
