package machined

import (
	"errors"
	"reflect"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

// The restore owner reserves this mapping before creating any destination disk.
// Data is an acknowledgement of the existing allocation owner, not another disk.
type PortableRestoreVolume struct {
	SourceID      string           `json:"source_id" yaml:"source_id"`
	DestinationID string           `json:"destination_id" yaml:"destination_id"`
	Data          *DataVolume      `json:"data,omitempty" yaml:"data,omitempty"`
	Copy          RootCopyEvidence `json:"copy" yaml:"copy"`
}

func (p PortableRestore) sourceVolumes() []runtimebackup.Volume {
	m := p.Archive.Manifest
	if m.Storage == nil {
		return m.Volumes
	}
	ordered := make([]runtimebackup.Volume, 0, len(m.Volumes))
	for _, a := range m.Storage.Attachments {
		for _, v := range m.Volumes {
			if v.ID == a.VolumeID {
				ordered = append(ordered, v)
				break
			}
		}
	}
	return ordered
}

func (p PortableRestore) sourceMember(i int) runtimebackup.Member {
	volumes := p.sourceVolumes()
	if i < 0 || i >= len(volumes) {
		return runtimebackup.Member{}
	}
	name := "volumes/" + volumes[i].ID + ".raw"
	for _, m := range p.Archive.Members {
		if m.Name == name {
			return m
		}
	}
	return runtimebackup.Member{}
}

func (p PortableRestore) volumeCopy(i int) RootCopyEvidence {
	if p.Archive.Manifest.Schema == 1 {
		return p.Copy
	}
	return p.Volumes[i].Copy
}

func (p PortableRestore) copiedAllVolumes() bool {
	for i := range p.sourceVolumes() {
		c, m := p.volumeCopy(i), p.sourceMember(i)
		if c.Bytes != m.Bytes || c.SHA256 != m.SHA256 {
			return false
		}
	}
	return true
}

func validatePortableRestoreStorage(p PortableRestore) error {
	if p.Archive.Manifest.Schema == 1 {
		if len(p.Volumes) != 0 || p.LayoutID != "" || p.Layout != nil {
			return ErrPortableRestore
		}
		return nil
	}
	if p.Copy != (RootCopyEvidence{}) {
		return ErrPortableRestore
	}
	if p.Machine == nil {
		if len(p.Volumes) != 0 || p.LayoutID != "" || p.Layout != nil {
			return ErrPortableRestore
		}
		return nil
	}
	source := p.sourceVolumes()
	if len(source) < 1 || len(p.Volumes) != len(source) || !importIDPattern.MatchString(p.LayoutID) {
		return ErrPortableRestore
	}
	ids, guids := map[string]bool{}, map[string]bool{}
	ids[p.Machine.ID], ids[p.ID] = true, true
	ids[p.Archive.Manifest.ID], ids[p.Archive.Manifest.Machine.SourceID] = true, true
	ids[p.Archive.Manifest.Storage.LayoutID], ids[p.Archive.Manifest.Storage.GenerationID] = true, true
	for _, a := range p.Archive.Manifest.Storage.Attachments {
		ids[a.CheckpointID] = true
		guids[a.SnapshotGUID] = true
	}
	for _, v := range source {
		ids[v.ID], guids[v.SourceGUID] = true, true
	}
	if ids[p.LayoutID] {
		return ErrPortableRestore
	}
	ids[p.LayoutID] = true
	for i, v := range p.Volumes {
		if v.SourceID != source[i].ID || !importIDPattern.MatchString(v.DestinationID) || ids[v.DestinationID] {
			return ErrPortableRestore
		}
		ids[v.DestinationID] = true
		guid := ""
		if i == 0 {
			if v.Data != nil {
				return ErrPortableRestore
			}
			if p.Root != nil {
				if p.Root.ID != v.DestinationID {
					return ErrPortableRestore
				}
				guid = p.Root.GUID
			}
		} else if v.Data != nil {
			d := *v.Data
			key := p.Archive.Manifest.Storage.Attachments[i].Key
			if validateDataVolume(d) != nil || d.Stage != "ready" || d.ID != v.DestinationID || d.MachineID != p.Machine.ID || p.Root == nil || d.StoreID != p.Root.StoreID || d.Key != key || d.RequestID != d.ID || d.ActorUID != p.ActorUID || d.CapacityBytes != source[i].Bytes {
				return ErrPortableRestore
			}
			guid = d.GUID
		}
		if guid != "" {
			if guids[guid] {
				return ErrPortableRestore
			}
			guids[guid] = true
		}
		if v.Copy != (RootCopyEvidence{}) {
			m := p.sourceMember(i)
			if guid == "" || v.Copy.Bytes != m.Bytes || v.Copy.SHA256 != m.SHA256 || v.Copy.WrittenBytes < 0 || v.Copy.WrittenBytes > m.Bytes {
				return ErrPortableRestore
			}
		}
		if p.Stage != "preparing" && (guid == "" || p.Root == nil) {
			return ErrPortableRestore
		}
	}
	if p.Stage != "preparing" && p.Stage != "copying" && (!p.copiedAllVolumes() || p.Layout == nil) {
		return ErrPortableRestore
	}
	if p.Layout != nil {
		if validateStorageLayout(*p.Layout) != nil || p.Layout.ID != p.LayoutID || p.Layout.MachineID != p.Machine.ID || p.Layout.ActorUID != p.ActorUID || p.Layout.RequestID != p.ID || p.Layout.PreviousLayoutID != "" || !reflect.DeepEqual(p.Layout.Storage, p.destinationStorage()) {
			return ErrPortableRestore
		}
	}
	return nil
}

func (p PortableRestore) destinationStorage() PersistentStorage {
	if p.Root == nil {
		return PersistentStorage{}
	}
	s := rootStorage(*p.Root)
	s.Layout = 2
	for _, v := range p.Volumes[1:] {
		if v.Data == nil {
			return PersistentStorage{}
		}
		d := *v.Data
		s.Volumes = append(s.Volumes, PersistentVolume{ID: d.ID, Role: "data", Key: d.Key, StoreID: d.StoreID, GUID: d.GUID, Bytes: d.CapacityBytes})
	}
	return s
}

func restorePoolBudget(archive runtimebackup.Receipt) int64 {
	n := archive.Manifest.Artifacts[0].Bytes + 1<<30
	for _, v := range archive.Manifest.Volumes {
		n += v.Bytes
	}
	return n
}

func storagePurposeEligible(spec MachineSpec) bool {
	return spec.Purpose == "" || (spec.Purpose == PortableRestorePurpose || spec.Purpose == GenerationClonePurpose) && spec.GuestIdentity == 1
}

func portableRestoreError(err error) error { return errors.Join(ErrPortableRestore, err) }

func matchesRestoreStorageRequest(archive runtimebackup.Receipt, q PortableRestoreRequest) bool {
	if archive.Manifest.Schema == 1 {
		return q.StorageLayoutID == ""
	}
	return archive.Manifest.Storage != nil && q.StorageLayoutID == archive.Manifest.Storage.LayoutID
}
