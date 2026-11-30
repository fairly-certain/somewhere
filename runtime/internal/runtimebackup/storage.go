package runtimebackup

import "strconv"

// StorageLayout keeps guest attachment order separate from the archive's
// deterministic member order. These are source identities, never host paths.
type StorageLayout struct {
	LayoutID     string       `json:"layout_id"`
	GenerationID string       `json:"generation_id"`
	Attachments  []Attachment `json:"attachments"`
}

type Attachment struct {
	VolumeID     string `json:"volume_id"`
	Key          string `json:"key,omitempty"`
	CheckpointID string `json:"checkpoint_id"`
	SnapshotGUID string `json:"snapshot_guid"`
}

func sourceGUID(value string) bool {
	guid, err := strconv.ParseUint(value, 10, 64)
	return err == nil && guid != 0 && strconv.FormatUint(guid, 10) == value
}

func (m Manifest) validateStorage() error {
	if m.Schema == 1 {
		if m.Storage != nil {
			return ErrArchive
		}
		return nil
	}
	s := m.Storage
	if m.Schema != 2 || s == nil || !idPattern.MatchString(s.LayoutID) || !idPattern.MatchString(s.GenerationID) || len(m.Volumes) > 16 || len(s.Attachments) != len(m.Volumes) {
		return ErrArchive
	}
	volumes, ids, guids := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, volume := range m.Volumes {
		volumes[volume.ID], ids[volume.ID], guids[volume.SourceGUID] = true, true, true
	}
	ids[s.LayoutID], ids[s.GenerationID] = true, true
	attached, keys := map[string]bool{}, map[string]bool{}
	for i, a := range s.Attachments {
		if !volumes[a.VolumeID] || attached[a.VolumeID] || !idPattern.MatchString(a.CheckpointID) || ids[a.CheckpointID] || !sourceGUID(a.SnapshotGUID) || guids[a.SnapshotGUID] {
			return ErrArchive
		}
		if i == 0 && (a.VolumeID != m.Volumes[0].ID || a.Key != "") || i > 0 && (!namePattern.MatchString(a.Key) || a.Key == "root" || keys[a.Key]) {
			return ErrArchive
		}
		attached[a.VolumeID], ids[a.CheckpointID], guids[a.SnapshotGUID], keys[a.Key] = true, true, true, true
	}
	return nil
}
