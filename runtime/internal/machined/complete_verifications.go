package machined

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

const completeVerificationCapability = "complete-base-verification"

type VerificationCloneStorage struct {
	CloneID     string        `json:"clone_id" yaml:"clone_id"`
	Layout      StorageLayout `json:"layout" yaml:"layout"`
	Filesystems []CleanRoot   `json:"filesystems" yaml:"filesystems"`
}

func verificationCloneSourceValid(c BaseVerificationClone, source BaseGeneration) bool {
	if source.DiskGenerationID == "" {
		return c.Storage == nil && c.Root.CloneSource == (VolumeCloneOrigin{}) && c.Root.OriginGUID == source.SnapshotGUID
	}
	s := c.Storage
	if s == nil || !importIDPattern.MatchString(s.CloneID) || validateStorageLayout(s.Layout) != nil || s.Layout.MachineID != c.Machine.ID || len(s.Filesystems) != len(s.Layout.Storage.Volumes) || c.Root.CloneSource.GenerationID != source.DiskGenerationID || c.Root.OriginGUID != c.Root.CloneSource.SnapshotGUID {
		return false
	}
	for i, v := range s.Layout.Storage.Volumes {
		if !validCleanFilesystem(s.Filesystems[i], v.Bytes) || i == 0 && (v.ID != c.Root.ID || v.GUID != c.Root.GUID || v.Bytes != c.Root.CapacityBytes) {
			return false
		}
	}
	return true
}

func (r *Registry) completeVerificationRecords(ctx context.Context, p BaseVerificationPlan) error {
	ctx = r.retainedPreparationContext(ctx)
	g, err := r.baseGeneration(ctx, p.Source.ID)
	if err != nil || g != p.Source {
		return errors.Join(ErrBaseVerification, err)
	}
	source, err := r.completeCandidateSource(ctx, g)
	if err != nil || source.Layout.ID != p.StorageLayoutID || source.Machine != p.SourceMachine {
		return errors.Join(ErrBaseVerification, err)
	}
	for _, c := range p.Clones {
		cloned, err := r.cloneForMachine(ctx, c.Machine.ID)
		if err != nil || cloned == nil || cloned.Stage != "ready" || cloned.CandidateID != g.ID || cloned.Source.ID != g.DiskGenerationID || cloned.ActorUID != p.ActorUID || cloned.Machine != c.Machine || cloned.Root == nil || *cloned.Root != c.Root || c.Storage == nil || c.Storage.CloneID != cloned.ID || !reflect.DeepEqual(cloned.Layout, &c.Storage.Layout) || !reflect.DeepEqual(cloned.Filesystems, c.Storage.Filesystems) {
			return errors.Join(ErrBaseVerification, err)
		}
	}
	prepared, err := r.builderPreparation(ctx, g.CaptureID)
	if err != nil || prepared.Application == nil || prepared.Storage == nil || prepared.Storage.Layout.ID != p.StorageLayoutID || prepared.Application.Inputs.SHA256 != p.SealingSHA256 || prepared.Application.Review.Data.DataResultSHA256 != p.DataResultSHA256 {
		return errors.Join(ErrBaseVerification, err)
	}
	return nil
}

func (r *Registry) completeVerificationCloneCurrent(ctx context.Context, c BaseVerificationClone) error {
	cloned, err := r.cloneForMachine(ctx, c.Machine.ID)
	if err != nil || cloned == nil || cloned.Stage != "ready" || c.Storage == nil || cloned.ID != c.Storage.CloneID || cloned.Machine != c.Machine || cloned.Root == nil || *cloned.Root != c.Root || !reflect.DeepEqual(cloned.Layout, &c.Storage.Layout) || !reflect.DeepEqual(cloned.Filesystems, c.Storage.Filesystems) {
		return errors.Join(ErrBaseVerification, err)
	}
	head, err := r.StorageHead(ctx, c.Machine.ID)
	if err != nil || !reflect.DeepEqual(head.Layout, &c.Storage.Layout) {
		return errors.Join(ErrBaseVerification, err)
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" {
		return errors.Join(ErrBaseVerification, err)
	}
	return r.inspectSelectedStorage(ctx, *store, cloned.storage(), cloned.Data)
}

func (r *Registry) completeVerificationSource(ctx context.Context, p BaseVerificationPlan) error {
	if err := r.completeVerificationRecords(ctx, p); err != nil {
		return err
	}
	g, err := r.completeCandidateSource(ctx, p.Source)
	if err != nil {
		return err
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil {
		return errors.Join(ErrBaseVerification, err)
	}
	if err := r.verifyDiskGeneration(ctx, *store, g); err != nil {
		return err
	}
	for _, c := range p.Clones {
		if err := r.completeVerificationCloneCurrent(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

// Called under storageMu. All source and destination authority precedes intent.
func (r *Registry) prepareCompleteVerification(ctx context.Context, q BaseVerificationRequest, actor uint32) (BaseVerificationPlan, error) {
	var p BaseVerificationPlan
	g, err := r.baseGeneration(ctx, q.GenerationID)
	if err != nil {
		return p, failedAt(verificationStepSource, fmt.Errorf("candidate %s: %w", q.GenerationID, err))
	}
	source, err := r.completeCandidateSource(ctx, g)
	if err != nil || source.Layout.ID != q.StorageLayoutID {
		return p, failedAt(verificationStepSource, errors.Join(ErrBaseVerification, fmt.Errorf("candidate %s is not a complete capture of layout %s", g.ID, q.StorageLayoutID), err))
	}
	prepared, err := r.builderPreparation(ctx, g.CaptureID)
	if err != nil || prepared.Application == nil || prepared.Storage == nil {
		return p, failedAt(verificationStepSource, errors.Join(ErrBaseVerification, fmt.Errorf("capture %s has no complete application preparation", g.CaptureID), err))
	}
	id, err := newResourceID()
	if err != nil {
		return p, err
	}
	now := time.Now().UTC()
	p = BaseVerificationPlan{ID: id, Gate: q.Gate.Effective(), StorageLayoutID: q.StorageLayoutID, Source: g, SourceMachine: source.Machine, SealingSHA256: prepared.Application.Inputs.SHA256, DataResultSHA256: prepared.Application.Review.Data.DataResultSHA256, ActorUID: actor, RequestID: q.RequestID, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	machines := []string{q.FirstMachineID, q.SecondMachineID}[:p.Gate.Clones()]
	for _, machine := range machines {
		cloned, err := r.cloneForMachine(ctx, machine)
		if err != nil || cloned == nil || cloned.Stage != "ready" || cloned.Root == nil || cloned.Layout == nil {
			return p, failedAt(verificationStepClones, errors.Join(ErrBaseVerification, fmt.Errorf("machine %s is not a ready verification clone", machine), err))
		}
		p.Clones = append(p.Clones, BaseVerificationClone{Machine: cloned.Machine, Root: *cloned.Root, Storage: &VerificationCloneStorage{CloneID: cloned.ID, Layout: *cloned.Layout, Filesystems: cloned.Filesystems}})
	}
	if validateVerificationPlan(p) != nil {
		return p, failedAt(verificationStepClones, errors.Join(ErrBaseVerification, fmt.Errorf("the clones do not form a %s plan for candidate %s", p.Gate, g.ID)))
	}
	if err := r.completeVerificationSource(ctx, p); err != nil {
		return p, failedAt(verificationStepSource, err)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return p, failedAt(verificationStepRecord, err)
	}
	second, secondRoot := planSecondColumns(p)
	_, err = r.db.ExecContext(ctx, "INSERT INTO base_verifications("+verificationPlanColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?)", p.ID, g.ID, p.Clones[0].Machine.ID, p.Clones[0].Root.ID, second, secondRoot, actor, p.RequestID, p.Stage, raw, q.StorageLayoutID)
	return p, failedAt(verificationStepRecord, err)
}

func (r *Registry) verificationCloneAdmission(ctx context.Context, p BaseVerificationPlan, c BaseVerificationClone) error {
	if p.StorageLayoutID == "" {
		return r.builderSealBusy(ctx, c.Machine.ID)
	}
	if !verificationMember(p, c) || p.Stage != "planned" {
		return ErrBaseVerification
	}
	head, err := r.StorageHead(ctx, c.Machine.ID)
	if err != nil || c.Storage == nil || !reflect.DeepEqual(head.Layout, &c.Storage.Layout) {
		return errors.Join(ErrBaseVerification, err)
	}
	if err := r.builderStorageBusy(ctx, c.Machine.ID); err != nil {
		return err
	}
	return r.machineWorkBusyWithCancellation(ctx, c.Machine.ID, "", nil)
}

func (r *Registry) verificationBootStorage(ctx context.Context, p BaseVerificationPlan, c BaseVerificationClone) (*baseverify.Storage, error) {
	if c.Storage == nil {
		return nil, nil
	}
	var id string
	if err := r.db.QueryRowContext(ctx, "SELECT id FROM launch_attempts WHERE machine_id=? AND stage='running' AND json_extract(record,'$.desired')='running'", c.Machine.ID).Scan(&id); err != nil {
		return nil, err
	}
	a, err := r.launchAttempt(ctx, id)
	if err != nil || !completeVerificationAttempt(p, c, a) {
		return nil, errors.Join(ErrBaseVerification, err)
	}
	devices, err := r.checkedGuestStorageDevices(ctx, &c.Storage.Layout, a)
	if err != nil {
		return nil, err
	}
	storage := verificationStorage(c, devices)
	return storage, storage.Validate()
}

func verificationStorage(c BaseVerificationClone, devices []PortableStorageDevice) *baseverify.Storage {
	s := &baseverify.Storage{LayoutID: c.Storage.Layout.ID, LayoutSHA256: layoutDigest(&c.Storage.Layout)}
	for i, v := range c.Storage.Layout.Storage.Volumes {
		key, target := v.Key, builderStorageRoles[v.Key]
		if i == 0 {
			key, target = "root", "/"
		}
		s.Volumes = append(s.Volumes, baseverify.StorageVolume{ID: v.ID, GUID: v.GUID, Key: key, Bytes: v.Bytes, UUID: c.Storage.Filesystems[i].UUID, Path: devices[i].Path, Serial: devices[i].Serial, Target: target})
	}
	return s
}

func verificationBootStorageValid(b BaseVerificationBoot) bool {
	if b.Clone.Storage == nil {
		return b.Storage == nil
	}
	if b.Storage == nil || validateStorageLayout(b.Clone.Storage.Layout) != nil || len(b.Clone.Storage.Filesystems) != len(b.Clone.Storage.Layout.Storage.Volumes) || b.Storage.Validate() != nil || len(b.Storage.Volumes) != len(b.Clone.Storage.Layout.Storage.Volumes) {
		return false
	}
	devices := make([]PortableStorageDevice, len(b.Storage.Volumes))
	for i, v := range b.Storage.Volumes {
		devices[i] = PortableStorageDevice{Path: v.Path, Bytes: v.Bytes, Serial: v.Serial}
	}
	return reflect.DeepEqual(b.Storage, verificationStorage(b.Clone, devices))
}

func (r *Registry) recheckVerificationBootStorage(ctx context.Context, b BaseVerificationBoot, p BaseVerificationPlan) error {
	if b.Storage == nil {
		if p.StorageLayoutID != "" {
			return ErrBaseVerification
		}
		return nil
	}
	actual, err := r.verificationBootStorage(ctx, p, b.Clone)
	if err != nil || !reflect.DeepEqual(actual, b.Storage) {
		return errors.Join(ErrBaseVerification, err)
	}
	return nil
}
