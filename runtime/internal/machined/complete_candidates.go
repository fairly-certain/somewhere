package machined

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"time"
)

const completeCandidateCapability = "complete-base-candidates"

// completeCandidateSource resolves the immutable metadata graph without native
// work. A candidate never borrows a root checkpoint from its complete source.
func (r *Registry) completeCandidateSource(ctx context.Context, item BaseGeneration) (DiskGeneration, error) {
	var empty DiskGeneration
	if validateGeneration(item) != nil || item.DiskGenerationID == "" {
		return empty, ErrBaseGeneration
	}
	capture, err := scanBuilderCapture(r.db.QueryRowContext(ctx, "SELECT "+builderCaptureColumns+" FROM builder_seal_captures WHERE reservation_id=?", item.CaptureID))
	if err != nil || capture.Stage != "captured" || capture.Complete == nil || capture.Complete.GenerationID != item.DiskGenerationID {
		return empty, errors.Join(ErrBaseGeneration, err)
	}
	g, err := r.diskGeneration(ctx, item.DiskGenerationID)
	if err != nil || g.Stage != "ready" || g.SealID != item.CaptureID || layoutDigest(&g.Layout) != item.StorageSHA256 || sealingDigest(g) != item.SnapshotSetSHA256 || !reflect.DeepEqual(g.Layout, capture.Complete.Storage.Layout) {
		return empty, errors.Join(ErrBaseGeneration, err)
	}
	return g, nil
}

func (r *Registry) prepareCompleteCandidate(ctx context.Context, q BaseGenerationRequest, actor uint32) (BaseGeneration, error) {
	var item BaseGeneration
	capture, err := scanBuilderCapture(r.db.QueryRowContext(ctx, "SELECT "+builderCaptureColumns+" FROM builder_seal_captures WHERE reservation_id=?", q.CaptureID))
	if err != nil || capture.Stage != "captured" || capture.Complete == nil || capture.Complete.Storage.Layout.ID != q.StorageLayoutID {
		return item, errors.Join(ErrBaseGeneration, err)
	}
	g, err := r.diskGeneration(ctx, capture.Complete.GenerationID)
	if err != nil || g.Stage != "ready" || g.SealID != q.CaptureID {
		return item, errors.Join(ErrBaseGeneration, err)
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != g.Layout.Storage.Volumes[0].StoreID {
		return item, errors.Join(ErrBaseGeneration, err)
	}
	if err := r.verifyDiskGeneration(ctx, *store, g); err != nil {
		return item, err
	}
	id, err := newResourceID()
	if err != nil {
		return item, err
	}
	item = BaseGeneration{ID: id, CaptureID: q.CaptureID, DiskGenerationID: g.ID, StorageSHA256: layoutDigest(&g.Layout), SnapshotSetSHA256: sealingDigest(g), ActorUID: actor, RequestID: q.RequestID, CreatedAt: time.Now().UTC()}
	if _, err := r.completeCandidateSource(ctx, item); err != nil {
		return item, err
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO base_generations(id,capture_id,disk_generation_id,actor_uid,request_id,record) VALUES(?,?,?,?,?,?)", item.ID, item.CaptureID, item.DiskGenerationID, actor, item.RequestID, raw)
	return item, err
}

func (r *Registry) createCompleteVerificationClone(ctx context.Context, q VerificationCloneRequest, actor uint32) (MachineReceipt, error) {
	var receipt MachineReceipt
	if !importIDPattern.MatchString(q.StorageLayoutID) {
		return receipt, ErrBaseGeneration
	}
	candidate, err := r.baseGeneration(ctx, q.GenerationID)
	if err != nil {
		return receipt, err
	}
	g, err := r.completeCandidateSource(ctx, candidate)
	if err != nil || g.Layout.ID != q.StorageLayoutID || q.DiskGiB != g.Machine.Spec.DiskGiB {
		return receipt, errors.Join(ErrBaseGeneration, err)
	}
	var existing int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM generation_clones WHERE actor_uid=? AND request_id=?", actor, q.RequestID).Scan(&existing); err != nil {
		return receipt, err
	}
	request := GenerationCloneRequest{RequestID: q.RequestID, GenerationID: g.ID, Name: q.Name, CPUs: q.CPUs, MemoryMiB: q.MemoryMiB}
	cloned, err := r.cloneDiskGeneration(ctx, request, actor, cloneSourceBinding{CandidateID: candidate.ID})
	if err != nil {
		return receipt, err
	}
	if cloned.Stage != "ready" || cloned.CandidateID != candidate.ID {
		return receipt, ErrBaseGeneration
	}
	return MachineReceipt{Machine: cloned.Machine, AlreadyPresent: existing != 0}, nil
}

func (r *Registry) candidateCloneBinding(ctx context.Context, c GenerationClone) error {
	b, err := r.baseGeneration(ctx, c.CandidateID)
	if err != nil || b.DiskGenerationID != c.Source.ID || b.StorageSHA256 != layoutDigest(&c.Source.Layout) || b.SnapshotSetSHA256 != sealingDigest(c.Source) {
		return errors.Join(ErrGenerationClone, err)
	}
	capture, err := scanBuilderCapture(r.db.QueryRowContext(ctx, "SELECT "+builderCaptureColumns+" FROM builder_seal_captures WHERE reservation_id=?", b.CaptureID))
	if err != nil || capture.Complete == nil || !reflect.DeepEqual(c.SourceFilesystems, capture.Complete.Filesystems) {
		return errors.Join(ErrGenerationClone, err)
	}
	return nil
}
