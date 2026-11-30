package baseverify

import (
	_ "embed"
	"encoding/json"
	"regexp"
)

// Storage binds one boot's native devices to the clone's persistent filesystems.
// It is observational authority only; it never permits formatting or mounting.
type Storage struct {
	LayoutID     string          `json:"layout_id" yaml:"layout_id"`
	LayoutSHA256 string          `json:"layout_sha256" yaml:"layout_sha256"`
	Volumes      []StorageVolume `json:"volumes" yaml:"volumes"`
}

type StorageVolume struct {
	ID     string `json:"id" yaml:"id"`
	GUID   string `json:"guid" yaml:"guid"`
	Key    string `json:"key" yaml:"key"`
	Bytes  int64  `json:"bytes" yaml:"bytes"`
	UUID   string `json:"uuid" yaml:"uuid"`
	Path   string `json:"path" yaml:"path"`
	Serial string `json:"serial" yaml:"serial"`
	Target string `json:"target" yaml:"target"`
}

//go:embed storage_profile.json
var storageProfileJSON string

// ApplicationStorageProfile is shared by builder preparation and verification.
// Retaining its exact bytes preserves previously selected preparation recipes.
func ApplicationStorageProfile() string { return storageProfileJSON }

var applicationStorageRoles = func() map[string]string {
	var p struct {
		Roles map[string]string `json:"roles"`
	}
	if err := json.Unmarshal([]byte(storageProfileJSON), &p); err != nil {
		panic(err)
	}
	return p.Roles
}()

var storageNumber = regexp.MustCompile(`^[0-9]{1,20}$`)

func (s *Storage) Validate() error {
	if s == nil {
		return nil
	}
	if !idPattern.MatchString(s.LayoutID) || !digestPattern.MatchString(s.LayoutSHA256) || len(s.Volumes) < 1 || len(s.Volumes) > 1+len(applicationStorageRoles) {
		return ErrInspection
	}
	ids, guids, keys, uuids, serials := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, v := range s.Volumes {
		target := applicationStorageRoles[v.Key]
		if v.Key == "root" {
			target = "/"
		}
		if !idPattern.MatchString(v.ID) || !storageNumber.MatchString(v.GUID) || v.GUID == "0" || ids[v.ID] || guids[v.GUID] || keys[v.Key] || !idPattern.MatchString(v.UUID) || v.UUID == "00000000000000000000000000000000" || uuids[v.UUID] || !storageNumber.MatchString(v.Serial) || serials[v.Serial] || v.Bytes <= 0 || v.Path != "/dev/vd"+string(rune('a'+i)) || target == "" || v.Target != target || (i == 0) != (v.Key == "root") {
			return ErrInspection
		}
		ids[v.ID], guids[v.GUID], keys[v.Key], uuids[v.UUID], serials[v.Serial] = true, true, true, true, true
	}
	return nil
}
