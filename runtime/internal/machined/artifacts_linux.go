package machined

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

// ImportArtifact persists intent before creating a candidate. Only this owner
// publishes artifact bytes and the registry receipt. All uploads are serialized
// without holding a database transaction during network or disk I/O.
func (r *Registry) ImportArtifact(ctx context.Context, archive *runtimeimage.IncomingArchive, actor uint32) (receipt ArtifactReceipt, resultErr error) {
	r.artifactMu.Lock()
	defer r.artifactMu.Unlock()
	if err := ctx.Err(); err != nil {
		return receipt, err
	}
	root, err := r.openArtifactRoot()
	if err != nil {
		return receipt, err
	}
	defer func() { _ = root.Close() }()
	if err := requireArtifactSpace(root.Name(), archive.ArchiveSize()); err != nil {
		return receipt, err
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return receipt, err
	}
	id := hex.EncodeToString(idBytes)
	description := archive.Description()
	payload, err := json.Marshal(description)
	if err != nil {
		return receipt, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := r.db.ExecContext(ctx, `INSERT INTO artifact_imports
(id,kind,digest,description,stage,actor_uid,created_at,updated_at) VALUES(?,?,?,?,'receiving',?,?,?)`,
		id, description.Kind, description.ManifestSHA256, payload, actor, now, now); err != nil {
		return receipt, err
	}
	stage := "incoming/" + id
	verified := false
	defer func() {
		if resultErr == nil || verified {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		resultErr = errors.Join(resultErr, removeIncoming(root, id), r.failArtifactImport(cleanup, id, "import-failed"))
	}()
	if err := root.Mkdir(stage, 0o700); err != nil {
		return receipt, err
	}
	if err := archive.Receive(ctx, filepath.Join(root.Name(), stage)); err != nil {
		return receipt, err
	}
	if err := archive.Verify(ctx, filepath.Join(root.Name(), stage)); err != nil {
		return receipt, err
	}
	if err := freezeArtifact(root, stage, description, 0o700); err != nil {
		return receipt, err
	}
	// A failure after this point retains the candidate and its durable intent
	// for startup recovery rather than deleting potentially published bytes.
	verified = true
	if _, err := r.db.ExecContext(ctx, `UPDATE artifact_imports SET stage='verified',updated_at=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339Nano), id); err != nil {
		return receipt, err
	}
	return r.publishArtifact(ctx, root, id, description)
}
