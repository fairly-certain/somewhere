package machined

import (
	"cmp"
	"encoding/json"
	"reflect"
	"slices"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

// PortableVolumeCopy owns one temporary reader and its acknowledged raw copy.
// Its position is the source generation's immutable attachment position.
type PortableVolumeCopy struct {
	ReaderID    string           `json:"reader_id" yaml:"reader_id"`
	ScratchGUID string           `json:"scratch_guid,omitempty" yaml:"scratch_guid,omitempty"`
	Filesystem  *CleanRoot       `json:"filesystem,omitempty" yaml:"filesystem,omitempty"`
	Copy        RootCopyEvidence `json:"copy" yaml:"copy"`
	Cleaned     bool             `json:"cleaned,omitempty" yaml:"cleaned,omitempty"`
}

func (p PortableExport) sourceMachine() Machine {
	if p.Disks != nil {
		return p.Disks.Machine
	}
	return p.Source.Machine
}
func (p PortableExport) sourceID() string {
	if p.Disks != nil {
		return p.Disks.ID
	}
	return p.Source.ID
}
func (p PortableExport) sourceStorage() PersistentStorage {
	if p.Disks != nil {
		return p.Disks.Layout.Storage
	}
	return rootStorage(p.Source.Root)
}
func (p PortableExport) readersCleaned() bool {
	return p.Disks != nil && len(p.VolumeCopies) > 0 && !slices.ContainsFunc(p.VolumeCopies, func(v PortableVolumeCopy) bool { return !v.Cleaned })
}
func (p PortableExport) volumeProgress(i int) PortableVolumeCopy {
	if p.Disks != nil {
		if i < 0 || i >= len(p.VolumeCopies) {
			return PortableVolumeCopy{}
		}
		return p.VolumeCopies[i]
	}
	if i != 0 {
		return PortableVolumeCopy{}
	}
	result := PortableVolumeCopy{ReaderID: p.ID, ScratchGUID: p.ScratchGUID, Copy: p.Copy}
	if p.Filesystem != (CleanRoot{}) {
		fs := p.Filesystem
		result.Filesystem = &fs
	}
	return result
}
func (p *PortableExport) setVolumeProgress(i int, next PortableVolumeCopy) {
	if p.Disks != nil {
		p.VolumeCopies = slices.Clone(p.VolumeCopies)
		p.VolumeCopies[i] = next
		return
	}
	p.ScratchGUID, p.Copy = next.ScratchGUID, next.Copy
	if next.Filesystem != nil {
		p.Filesystem = *next.Filesystem
	}
}
func validateExportStorage(p PortableExport) error {
	if p.Disks == nil {
		if validateCheckpoint(p.Source) != nil || p.Source.Stage != "ready" || len(p.VolumeCopies) != 0 {
			return ErrPortableExport
		}
	} else if validateDiskGeneration(*p.Disks) != nil || p.Disks.Stage != "ready" || p.Disks.SuspensionID != "" || p.Disks.SealID != "" || p.Source != (RootCheckpoint{}) || p.ScratchGUID != "" || p.Copy != (RootCopyEvidence{}) || p.Filesystem != (CleanRoot{}) || len(p.VolumeCopies) != len(p.Disks.Layout.Storage.Volumes) {
		return ErrPortableExport
	}
	if !reflect.DeepEqual(p.Storage, p.sourceStorage()) {
		return ErrPortableExport
	}
	seen := map[string]bool{p.ID: true}
	if p.Disks != nil {
		seen[p.Disks.ID], seen[p.Disks.Layout.ID] = true, true
		for i, v := range p.Storage.Volumes {
			seen[v.ID], seen[p.Disks.Snapshots[i].ID] = true, true
		}
	}
	for i, v := range p.Storage.Volumes {
		state := p.volumeProgress(i)
		if !importIDPattern.MatchString(state.ReaderID) || p.Disks != nil && seen[state.ReaderID] || state.ScratchGUID != "" && !validDiskGUID(state.ScratchGUID) || state.Copy.WrittenBytes < 0 || state.Copy.WrittenBytes > v.Bytes {
			return ErrPortableExport
		}
		seen[state.ReaderID] = true
		if state.Filesystem != nil && (i != 0 || state.Filesystem.Bytes != v.Bytes || !importIDPattern.MatchString(state.Filesystem.UUID) || !artifactDigestPattern.MatchString(state.Filesystem.SuperblockSHA256)) {
			return ErrPortableExport
		}
		if p.Stage != "preparing" && (state.ScratchGUID == "" || i == 0 && state.Filesystem == nil) {
			return ErrPortableExport
		}
		if state.Copy.Bytes != 0 || state.Copy.SHA256 != "" {
			if state.Copy.Bytes != v.Bytes || !artifactDigestPattern.MatchString(state.Copy.SHA256) || state.ScratchGUID == "" {
				return ErrPortableExport
			}
		}
		if (p.Stage == "packing" || p.Stage == "cleanup" || p.Stage == "ready") && state.Copy.Bytes != v.Bytes || state.Cleaned && p.Stage != "cleanup" && p.Stage != "ready" || p.Disks != nil && p.Stage == "ready" && !state.Cleaned {
			return ErrPortableExport
		}
	}
	return nil
}
func generationExportManifest(id string, source DiskGeneration, artifacts []PortableArtifact) runtimebackup.Manifest {
	m := source.Machine
	result := runtimebackup.Manifest{Schema: 2, ID: id, CapturedAt: source.UpdatedAt, Machine: runtimebackup.Machine{SourceID: m.ID, Name: m.Spec.Name, Architecture: m.Architecture, CPUs: m.Spec.CPUs, MemoryMiB: m.Spec.MemoryMiB, GuestUser: m.GuestUser, GuestProtocol: m.GuestProtocol, KernelRelease: m.KernelRelease}, Storage: &runtimebackup.StorageLayout{LayoutID: source.Layout.ID, GenerationID: source.ID}}
	for _, a := range artifacts {
		result.Artifacts = append(result.Artifacts, runtimebackup.Artifact{Kind: string(a.Description.Kind), ManifestSHA256: a.Description.ManifestSHA256, Bytes: a.ArchiveBytes})
	}
	for i, volume := range source.Layout.Storage.Volumes {
		result.Volumes = append(result.Volumes, runtimebackup.Volume{ID: volume.ID, Role: volume.Role, SourceGUID: volume.GUID, Bytes: volume.Bytes})
		result.Storage.Attachments = append(result.Storage.Attachments, runtimebackup.Attachment{VolumeID: volume.ID, Key: volume.Key, CheckpointID: source.Snapshots[i].ID, SnapshotGUID: source.Snapshots[i].GUID})
	}
	if len(result.Volumes) > 1 {
		slices.SortFunc(result.Volumes[1:], func(a, b runtimebackup.Volume) int { return cmp.Compare(a.ID, b.ID) })
	}
	return result
}
func (p PortableExport) expectedManifest() runtimebackup.Manifest {
	if p.Disks != nil {
		return generationExportManifest(p.ID, *p.Disks, p.Artifacts)
	}
	return exportManifest(p.ID, p.Source, p.Artifacts)
}
func (p PortableExport) stageMarker() ([]byte, error) {
	if p.Disks == nil {
		return json.Marshal(struct {
			ID         string `json:"ID"`
			Checkpoint string `json:"Checkpoint"`
			Snapshot   string `json:"Snapshot"`
		}{p.ID, p.Source.ID, p.Source.SnapshotGUID})
	}
	return json.Marshal(struct {
		ID         string                       `json:"ID"`
		Generation string                       `json:"Generation"`
		Storage    *runtimebackup.StorageLayout `json:"Storage"`
	}{p.ID, p.Disks.ID, p.Manifest.Storage})
}

func validateExportArtifacts(machine Machine, artifacts []PortableArtifact) error {
	if len(artifacts) != 3 {
		return ErrPortableExport
	}
	pins := []string{machine.Spec.ImageSHA256, machine.Spec.KernelSHA256, machine.Spec.VMMSHA256}
	for i, kind := range []runtimeimage.Kind{runtimeimage.ImageKind, runtimeimage.KernelKind, runtimeimage.VMMKind} {
		a := artifacts[i]
		if a.Description.Kind != kind || a.Description.ManifestSHA256 != pins[i] || a.Description.Architecture != machine.Architecture || a.ArchiveBytes < 1 {
			return ErrPortableExport
		}
	}
	return nil
}
