package baseverify

import (
	"reflect"
	"time"
)

// ProbeReceipt binds local SQL and repository effects to one checked guest boot.
// It is not a host campaign acknowledgement or publication permission.
type ProbeReceipt struct {
	Volumes            []VolumeProof `json:"volumes,omitempty" yaml:"volumes,omitempty"`
	Schema             int           `json:"schema" yaml:"schema"`
	Inspection         Receipt       `json:"inspection" yaml:"inspection"`
	SpecSHA256         string        `json:"spec_sha256" yaml:"spec_sha256"`
	RepositoriesSHA256 string        `json:"repositories_sha256" yaml:"repositories_sha256"`
	DatabaseOID        uint32        `json:"database_oid" yaml:"database_oid"`
	DatabaseSHA256     string        `json:"database_sha256" yaml:"database_sha256"`
	CheckedAt          time.Time     `json:"checked_at" yaml:"checked_at"`
}

func (r ProbeReceipt) Validate(e Envelope, p ProbeSpec) error {
	if p.Validate(e) != nil || r.Inspection.Validate(e) != nil || r.SpecSHA256 != p.SHA256() || !digestPattern.MatchString(r.RepositoriesSHA256) || r.DatabaseOID == 0 || !digestPattern.MatchString(r.DatabaseSHA256) || r.CheckedAt.IsZero() {
		return ErrInspection
	}
	if p.VolumePolicy == "" {
		if r.Schema != 1 || len(r.Volumes) != 0 {
			return ErrInspection
		}
		return nil
	}
	if r.Schema != 2 {
		return ErrInspection
	}
	expected, err := p.VolumeMarkers(e)
	if err != nil || len(expected) != len(r.Volumes) {
		return ErrInspection
	}
	for i, marker := range expected {
		if !reflect.DeepEqual(marker.Proof, r.Volumes[i]) {
			return ErrInspection
		}
	}
	return nil
}
