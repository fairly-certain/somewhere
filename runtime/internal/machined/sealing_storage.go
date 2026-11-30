package machined

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
)

const completeBuilderPreparationCapability = "complete-builder-preparation"

// SealStorageBinding freezes the whole builder selection. It is independent
// of guest mount evidence and does not certify captured disk contents.
type SealStorageBinding struct {
	BuilderID         string `json:"builder_id" yaml:"builder_id"`
	LayoutID          string `json:"layout_id" yaml:"layout_id"`
	LayoutSHA256      string `json:"layout_sha256" yaml:"layout_sha256"`
	FilesystemsSHA256 string `json:"filesystems_sha256" yaml:"filesystems_sha256"`
}

// SealingStorage binds current native device identities to the immutable
// filesystem plan. Initialization receipts are not reused as current proof.
type SealingStorage struct {
	Binding     SealStorageBinding      `json:"binding" yaml:"binding"`
	Layout      StorageLayout           `json:"layout" yaml:"layout"`
	Filesystems []BuilderFilesystem     `json:"filesystems" yaml:"filesystems"`
	Devices     []PortableStorageDevice `json:"devices" yaml:"devices"`
}

func sealingDigest(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func validateSealStorageBinding(b SealStorageBinding) error {
	if b == (SealStorageBinding{}) {
		return nil
	}
	if !importIDPattern.MatchString(b.BuilderID) || !importIDPattern.MatchString(b.LayoutID) || !artifactDigestPattern.MatchString(b.LayoutSHA256) || !artifactDigestPattern.MatchString(b.FilesystemsSHA256) {
		return ErrBuilderSeal
	}
	return nil
}

func validateSealingStorage(p *SealingStorage, b GuestPreparationBinding) error {
	if p == nil {
		if b.StorageLayoutID != "" || b.StorageSHA256 != "" {
			return ErrBuilderPreparation
		}
		return nil
	}
	if p.Binding == (SealStorageBinding{}) || validateSealStorageBinding(p.Binding) != nil || validateStorageLayout(p.Layout) != nil || p.Layout.ID != p.Binding.LayoutID || p.Layout.MachineID != b.MachineID || layoutDigest(&p.Layout) != p.Binding.LayoutSHA256 || sealingDigest(p.Filesystems) != p.Binding.FilesystemsSHA256 || b.StorageLayoutID != p.Layout.ID || b.StorageSHA256 != sealingDigest(p) || validateStorageDevices(&p.Layout, p.Devices, 2) != nil || len(p.Filesystems) != len(p.Layout.Storage.Volumes)-1 {
		return ErrBuilderPreparation
	}
	root := p.Layout.Storage.Volumes[0]
	if root.ID != b.RootID || root.GUID != b.RootGUID {
		return ErrBuilderPreparation
	}
	seen := map[string]bool{}
	for i, fs := range p.Filesystems {
		v := p.Layout.Storage.Volumes[i+1]
		if fs.VolumeID != v.ID || fs.Key != v.Key || fs.Bytes != v.Bytes || !importIDPattern.MatchString(fs.UUID) || fs.UUID == "00000000000000000000000000000000" || seen[fs.UUID] || builderStorageRoles[fs.Key] == "" || fs.Target != builderStorageRoles[fs.Key] {
			return ErrBuilderPreparation
		}
		seen[fs.UUID] = true
	}
	return nil
}

func (r *Registry) sealStorageBuilder(ctx context.Context, machine, layout string) (*BuilderStorage, error) {
	b, err := r.builderStorageForMachine(ctx, machine)
	if err != nil || b == nil || b.Stage != "ready" || b.Layout == nil || b.Layout.ID != layout {
		return nil, errors.Join(ErrBuilderSeal, err)
	}
	head, err := r.StorageHead(ctx, machine)
	if err != nil || head.Layout == nil || layoutDigest(head.Layout) != layoutDigest(b.Layout) {
		return nil, errors.Join(ErrBuilderSeal, err)
	}
	return b, nil
}

func sealStorageBinding(b BuilderStorage) SealStorageBinding {
	return SealStorageBinding{BuilderID: b.ID, LayoutID: b.LayoutID, LayoutSHA256: layoutDigest(b.Layout), FilesystemsSHA256: sealingDigest(b.Filesystems)}
}

func (r *Registry) inspectSealingStorage(ctx context.Context, seal BuilderSealReservation, a LaunchAttempt) (*SealingStorage, error) {
	if seal.Storage == (SealStorageBinding{}) {
		return nil, nil
	}
	b, err := r.sealStorageBuilder(ctx, seal.Machine.ID, seal.Storage.LayoutID)
	if err != nil || sealStorageBinding(*b) != seal.Storage || b.Root == nil || *b.Root != seal.Root || b.Machine != seal.Machine {
		return nil, errors.Join(ErrBuilderSeal, err)
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != b.StoreID {
		return nil, errors.Join(ErrBuilderSeal, err)
	}
	if err := r.inspectSelectedStorage(ctx, *store, b.storage(), b.Data); err != nil {
		return nil, err
	}
	devices, err := r.checkedGuestStorageDevices(ctx, b.Layout, a)
	if err != nil {
		return nil, err
	}
	return &SealingStorage{Binding: seal.Storage, Layout: *b.Layout, Filesystems: b.Filesystems, Devices: devices}, nil
}

func sameSealingStorage(a, b *SealingStorage) bool { return reflect.DeepEqual(a, b) }
