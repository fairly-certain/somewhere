package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"time"
)

const GenerationClonePurpose = "generation-clone"
const generationCloneColumns = "id,generation_id,machine_id,actor_uid,request_id,stage,record,candidate_id,publication_id"

var ErrGenerationClone = errors.New("complete generation clone is retained; inspect its source and destination or retry the unchanged request")

// generationCloneStep names each step of a complete-generation clone, in order.
type generationCloneStep uint8

const (
	cloneStepRequest generationCloneStep = iota + 1
	cloneStepOperation
	cloneStepSourceGeneration
	cloneStepSourceStorage
	cloneStepRootVolume
	cloneStepDataVolumes
	cloneStepStorageLayout
	cloneStepFilesystems
	cloneStepFirstBoot
	cloneStepIdentity
	cloneStepIdentityReboot
	cloneStepSecondBoot
	cloneStepStorageCheck
	cloneStepStop
)

var generationCloneStepNames = [...]string{
	cloneStepRequest:          "request",
	cloneStepOperation:        "operation",
	cloneStepSourceGeneration: "source-generation",
	cloneStepSourceStorage:    "source-storage",
	cloneStepRootVolume:       "root-volume",
	cloneStepDataVolumes:      "data-volumes",
	cloneStepStorageLayout:    "storage-layout",
	cloneStepFilesystems:      "filesystems",
	cloneStepFirstBoot:        "first-boot",
	cloneStepIdentity:         "identity",
	cloneStepIdentityReboot:   "identity-reboot",
	cloneStepSecondBoot:       "second-boot",
	cloneStepStorageCheck:     "storage-check",
	cloneStepStop:             "stop",
}

func (s generationCloneStep) String() string {
	if int(s) < len(generationCloneStepNames) && generationCloneStepNames[s] != "" {
		return generationCloneStepNames[s]
	}
	return "unknown"
}
func (generationCloneStep) runtimeStep() {}

type GenerationCloneRequest struct {
	RequestID    string `json:"request_id" yaml:"request_id"`
	GenerationID string `json:"generation_id" yaml:"generation_id"`
	Name         string `json:"name" yaml:"name"`
	CPUs         uint32 `json:"cpus" yaml:"cpus"`
	MemoryMiB    uint32 `json:"memory_mib" yaml:"memory_mib"`
}

type GenerationClone struct {
	PublicationID     string                       `json:"publication_id,omitempty" yaml:"publication_id,omitempty"`
	CandidateID       string                       `json:"candidate_id,omitempty" yaml:"candidate_id,omitempty"`
	SourceFilesystems []CleanRoot                  `json:"source_filesystems,omitempty" yaml:"source_filesystems,omitempty"`
	Filesystems       []CleanRoot                  `json:"filesystems,omitempty" yaml:"filesystems,omitempty"`
	ID                string                       `json:"id" yaml:"id"`
	ActorUID          uint32                       `json:"actor_uid" yaml:"actor_uid"`
	Request           GenerationCloneRequest       `json:"request" yaml:"request"`
	Source            DiskGeneration               `json:"source" yaml:"source"`
	Machine           Machine                      `json:"machine" yaml:"machine"`
	VolumeIDs         []string                     `json:"volume_ids" yaml:"volume_ids"`
	LayoutID          string                       `json:"layout_id" yaml:"layout_id"`
	Filesystem        CleanRoot                    `json:"filesystem,omitzero" yaml:"filesystem,omitempty"`
	Root              *RootDisk                    `json:"root,omitempty" yaml:"root,omitempty"`
	Data              []DataVolume                 `json:"data,omitempty" yaml:"data,omitempty"`
	Layout            *StorageLayout               `json:"layout,omitempty" yaml:"layout,omitempty"`
	Stage             string                       `json:"stage" yaml:"stage"`
	RecipeSHA256      string                       `json:"recipe_sha256" yaml:"recipe_sha256"`
	Preparation       *PortableIdentityPreparation `json:"preparation,omitempty" yaml:"preparation,omitempty"`
	FirstAttemptID    string                       `json:"first_attempt_id,omitempty" yaml:"first_attempt_id,omitempty"`
	SecondAttemptID   string                       `json:"second_attempt_id,omitempty" yaml:"second_attempt_id,omitempty"`
	Identity          *GuestInstanceIdentity       `json:"identity,omitempty" yaml:"identity,omitempty"`
	StorageCheck      *PortableStorageCheck        `json:"storage_check,omitempty" yaml:"storage_check,omitempty"`
	CreatedAt         time.Time                    `json:"created_at" yaml:"created_at"`
	UpdatedAt         time.Time                    `json:"updated_at" yaml:"updated_at"`
	ErrorCode         string                       `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

func validateGenerationCloneRequest(q GenerationCloneRequest) error {
	if !importIDPattern.MatchString(q.RequestID) || !importIDPattern.MatchString(q.GenerationID) || !machineNamePattern.MatchString(q.Name) || q.CPUs < 1 || q.CPUs > 32 || q.MemoryMiB < 128 || q.MemoryMiB > 1<<20 {
		return errors.Join(ErrGenerationClone, errors.New("a clone needs 32-character request and generation IDs, a valid machine name, 1 to 32 CPUs and 128 MiB to 1 TiB of RAM"))
	}
	return nil
}
func cloneMachineSpec(q GenerationCloneRequest, g DiskGeneration) MachineSpec {
	s := g.Machine.Spec
	s.Name, s.CPUs, s.MemoryMiB = q.Name, q.CPUs, q.MemoryMiB
	s.Purpose, s.GuestIdentity, s.GenerationID = GenerationClonePurpose, 1, ""
	return s
}
func (c GenerationClone) storage() PersistentStorage {
	if c.Root == nil {
		return PersistentStorage{}
	}
	s := rootStorage(*c.Root)
	s.Layout = 2
	for _, v := range c.Data {
		s.Volumes = append(s.Volumes, PersistentVolume{ID: v.ID, Role: "data", Key: v.Key, StoreID: v.StoreID, GUID: v.GUID, Bytes: v.CapacityBytes})
	}
	return s
}
func validateGenerationClone(c GenerationClone) error {
	if !importIDPattern.MatchString(c.ID) || validateGenerationCloneRequest(c.Request) != nil || validateDiskGeneration(c.Source) != nil || c.Source.Stage != "ready" || c.Source.SuspensionID != "" || !cloneSourceScopeValid(c) || c.Source.ID != c.Request.GenerationID || c.Machine.Spec != c.sourceBinding().machineSpec(c.Request, c.Source) || c.Machine.OwnerUID != c.ActorUID || c.Machine.RequestID != c.ID || !importIDPattern.MatchString(c.Machine.ID) || c.CreatedAt.IsZero() || c.UpdatedAt.Before(c.CreatedAt) || !artifactDigestPattern.MatchString(c.RecipeSHA256) || c.ErrorCode != "" && c.ErrorCode != "generation-clone-incomplete" || !importIDPattern.MatchString(c.LayoutID) || len(c.VolumeIDs) != len(c.Source.Snapshots) || len(c.Data) > len(c.VolumeIDs)-1 {
		return ErrGenerationClone
	}
	switch c.Stage {
	case "preparing", "identity-preparing", "identity-reboot", "activating", "stopping", "ready":
	default:
		return ErrGenerationClone
	}
	ids := map[string]bool{c.ID: true, c.Machine.ID: true, c.LayoutID: true, c.Source.ID: true, c.Source.Machine.ID: true, c.Source.Layout.ID: true}
	guids := map[string]bool{}
	for i, v := range c.Source.Layout.Storage.Volumes {
		ids[v.ID] = true
		ids[c.Source.Snapshots[i].ID] = true
		guids[v.GUID] = true
		guids[c.Source.Snapshots[i].GUID] = true
	}
	for _, id := range c.VolumeIDs {
		if !importIDPattern.MatchString(id) || ids[id] {
			return ErrGenerationClone
		}
		ids[id] = true
	}
	if c.Root != nil {
		d := c.Root
		if d.ID != c.VolumeIDs[0] || d.MachineID != c.Machine.ID || d.StoreID != c.Source.Layout.Storage.Volumes[0].StoreID || d.CloneSource != cloneVolumeOrigin(c.Source, 0) || d.CapacityBytes != d.CloneSource.Bytes || d.Stage != "ready" || !validDiskGUID(d.GUID) || d.OriginGUID != d.CloneSource.SnapshotGUID || d.GenerationID != c.Machine.Spec.GenerationID || d.ErrorCode != "" || guids[d.GUID] {
			return ErrGenerationClone
		}
		guids[d.GUID] = true
	}
	for i, d := range c.Data {
		if c.Root == nil || validateDataVolume(d) != nil || d.Stage != "ready" || d.ErrorCode != "" || d.ID != c.VolumeIDs[i+1] || d.MachineID != c.Machine.ID || d.StoreID != c.Root.StoreID || d.CloneSource != cloneVolumeOrigin(c.Source, i+1) || d.CapacityBytes != d.CloneSource.Bytes || d.ActorUID != c.ActorUID || d.RequestID != d.ID || d.Key != c.Source.Layout.Storage.Volumes[i+1].Key || guids[d.GUID] {
			return ErrGenerationClone
		}
		guids[d.GUID] = true
	}
	if c.Stage != "preparing" && (c.Root == nil || len(c.Data) != len(c.VolumeIDs)-1 || c.Layout == nil) {
		return ErrGenerationClone
	}
	if c.Layout != nil && (validateStorageLayout(*c.Layout) != nil || c.Layout.ID != c.LayoutID || c.Layout.ActorUID != c.ActorUID || c.Layout.RequestID != c.ID || c.Layout.PreviousLayoutID != "" || !reflect.DeepEqual(c.Layout.Storage, c.storage())) {
		return ErrGenerationClone
	}
	if c.Stage == "ready" && c.ErrorCode != "" {
		return ErrGenerationClone
	}
	return validateCloneIdentity(c)
}
func (r *Registry) generationClone(ctx context.Context, id string) (GenerationClone, error) {
	return r.generationCloneWithCache(ctx, id, nil)
}

func (r *Registry) generationCloneWithCache(ctx context.Context, id string, genCache map[string]DiskGeneration) (GenerationClone, error) {
	ctx = r.retainedPreparationContext(ctx)
	var c GenerationClone
	var source, machine, request, stage string
	var actor uint32
	var candidate, publication sql.NullString
	var raw []byte
	if err := r.db.QueryRowContext(ctx, "SELECT "+generationCloneColumns+" FROM generation_clones WHERE id=?", id).Scan(&c.ID, &source, &machine, &actor, &request, &stage, &raw, &candidate, &publication); err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || validateGenerationClone(c) != nil || c.ID != id || c.Source.ID != source || c.Machine.ID != machine || c.ActorUID != actor || c.Request.RequestID != request || c.Stage != stage || c.CandidateID != candidate.String || candidate.Valid != (c.CandidateID != "") || c.PublicationID != publication.String || publication.Valid != (c.PublicationID != "") {
		return GenerationClone{}, ErrGenerationClone
	}
	current, err := r.Machine(ctx, machine)
	if err != nil || current != c.Machine {
		return GenerationClone{}, errors.Join(ErrGenerationClone, err)
	}
	g, ok := genCache[source]
	if !ok {
		g, err = r.diskGeneration(ctx, source)
		if err != nil {
			return GenerationClone{}, errors.Join(ErrGenerationClone, err)
		}
		if genCache != nil {
			genCache[source] = g
		}
	}
	if !reflect.DeepEqual(c.Source, g) {
		return GenerationClone{}, ErrGenerationClone
	}
	if c.CandidateID != "" {
		if err := r.candidateCloneBinding(ctx, c); err != nil {
			return GenerationClone{}, err
		}
	}
	if err := r.publishedCloneBinding(ctx, c); err != nil {
		return GenerationClone{}, err
	}
	rows, err := r.db.QueryContext(ctx, "SELECT position,destination_id,source_snapshot_id,origin FROM generation_clone_members WHERE clone_id=? ORDER BY position", id)
	if err != nil {
		return c, err
	}
	i := 0
	for rows.Next() {
		var pos int
		var dest, snapshot string
		var raw []byte
		if err := rows.Scan(&pos, &dest, &snapshot, &raw); err != nil {
			_ = rows.Close()
			return c, err
		}
		var o VolumeCloneOrigin
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if pos != i || i >= len(c.VolumeIDs) || dest != c.VolumeIDs[i] || snapshot != c.Source.Snapshots[i].ID || d.Decode(&o) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || o != cloneVolumeOrigin(c.Source, i) {
			_ = rows.Close()
			return GenerationClone{}, ErrGenerationClone
		}
		i++
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return c, err
	}
	if i != len(c.VolumeIDs) {
		return GenerationClone{}, ErrGenerationClone
	}
	return c, r.checkCloneDestination(ctx, c)
}
func (r *Registry) cloneForMachine(ctx context.Context, machine string) (*GenerationClone, error) {
	var id string
	err := r.db.QueryRowContext(ctx, "SELECT id FROM generation_clones WHERE machine_id=?", machine).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c, err := r.generationClone(ctx, id)
	return &c, err
}
func (r *Registry) GenerationClones(ctx context.Context, actor uint32) ([]GenerationClone, error) {
	return r.generationClones(ctx, &actor)
}
func (r *Registry) generationClones(ctx context.Context, actor *uint32) ([]GenerationClone, error) {
	ctx = r.retainedPreparationContext(ctx)
	rows, err := r.db.QueryContext(ctx, "SELECT id FROM generation_clones ORDER BY id")
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	out := []GenerationClone{}
	genCache := map[string]DiskGeneration{}
	for _, id := range ids {
		c, err := r.generationCloneWithCache(ctx, id, genCache)
		if err != nil {
			return nil, err
		}
		if actor == nil || c.ActorUID == *actor {
			out = append(out, c)
		}
	}
	return out, nil
}
func (r *Registry) saveGenerationClone(ctx context.Context, c GenerationClone) error {
	if validateGenerationClone(c) != nil {
		return ErrGenerationClone
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, `UPDATE generation_clones SET stage=?,record=? WHERE id=? AND generation_id=? AND machine_id=? AND actor_uid=? AND request_id=?
 AND candidate_id IS ? AND publication_id IS ? AND NOT EXISTS(SELECT 1 FROM machine_destruction_reservations WHERE machine_id=? AND stage='held')`, c.Stage, raw, c.ID, c.Source.ID, c.Machine.ID, c.ActorUID, c.Request.RequestID, sql.NullString{String: c.CandidateID, Valid: c.CandidateID != ""}, sql.NullString{String: c.PublicationID, Valid: c.PublicationID != ""}, c.Machine.ID)
	return diskJournalResult(result, err)
}
func (r *Registry) generationCloneBusy(ctx context.Context, machine string) error {
	c, err := r.cloneForMachine(ctx, machine)
	if err != nil {
		return err
	}
	if c == nil {
		var count int
		err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM machines WHERE id=? AND json_extract(spec,'$.purpose')=?", machine, GenerationClonePurpose).Scan(&count)
		if err != nil || count != 0 {
			return errors.Join(ErrGenerationClone, err)
		}
		return nil
	}
	if c.Stage != "ready" || c.CandidateID != "" && c.PublicationID == "" {
		return ErrGenerationClone
	}
	return nil
}
func (r *Registry) generationCloneRetention(ctx context.Context, machine string) error {
	clones, err := r.generationClones(ctx, nil)
	if err != nil {
		return err
	}
	for _, c := range clones {
		if c.Source.Machine.ID != machine {
			continue
		}
		retirement, err := scanMachineRetirement(r.db.QueryRowContext(ctx, "SELECT "+machineRetirementColumns+" FROM machine_retirements WHERE machine_id=?", c.Machine.ID))
		if err != nil || retirement.Machine != c.Machine {
			return errors.Join(ErrGenerationClone, err)
		}
	}
	return nil
}

func cloneSourceScopeValid(c GenerationClone) bool {
	if c.CandidateID == "" {
		return c.PublicationID == "" && c.Source.SealID == "" && len(c.SourceFilesystems) == 0 && len(c.Filesystems) == 0
	}
	if c.PublicationID != "" && !importIDPattern.MatchString(c.PublicationID) || !importIDPattern.MatchString(c.CandidateID) || !importIDPattern.MatchString(c.Source.SealID) || len(c.SourceFilesystems) != len(c.Source.Layout.Storage.Volumes) {
		return false
	}
	for i, fs := range c.SourceFilesystems {
		if !validCleanFilesystem(fs, c.Source.Layout.Storage.Volumes[i].Bytes) {
			return false
		}
	}
	if c.Stage != "preparing" || len(c.Filesystems) > 0 {
		if len(c.Filesystems) != len(c.SourceFilesystems) || c.Filesystems[0] != c.Filesystem {
			return false
		}
		for i, fs := range c.Filesystems {
			if !validCleanFilesystem(fs, c.Source.Layout.Storage.Volumes[i].Bytes) || fs.UUID != c.SourceFilesystems[i].UUID {
				return false
			}
		}
	}
	return true
}
