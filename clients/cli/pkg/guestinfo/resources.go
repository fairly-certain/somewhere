package guestinfo

import (
	"fmt"
	"time"
)

// MachineResources separates guest configuration, host measurements and retained
// storage. A nil measurement is unavailable; a present zero is measured zero.
type MachineResources struct {
	ObservedAt               time.Time `json:"observed_at" yaml:"observed_at"`
	ConfiguredCPUs           uint32    `json:"configured_cpus" yaml:"configured_cpus"`
	ConfiguredMemoryBytes    uint64    `json:"configured_memory_bytes" yaml:"configured_memory_bytes"`
	LimitBytes               uint64    `json:"limit_bytes" yaml:"limit_bytes"`
	MeasuredMemoryBytes      *uint64   `json:"measured_memory_bytes,omitempty" yaml:"measured_memory_bytes,omitempty"`
	ReservationBytes         uint64    `json:"reservation_bytes" yaml:"reservation_bytes"`
	SnapshotReservationBytes uint64    `json:"snapshot_reservation_bytes" yaml:"snapshot_reservation_bytes"`
	SavedStateBytes          *uint64   `json:"saved_state_bytes,omitempty" yaml:"saved_state_bytes,omitempty"`
	SavedStatePhysicalBytes  *uint64   `json:"saved_state_physical_bytes,omitempty" yaml:"saved_state_physical_bytes,omitempty"`
	Reason                   string    `json:"reason,omitempty" yaml:"reason,omitempty"`
	ErrorCode                string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

// RuntimeResources aggregates host runtime resource observations across all guests.
type RuntimeResources struct {
	ObservedAt              time.Time `json:"observed_at" yaml:"observed_at"`
	MachineCount            int       `json:"machine_count" yaml:"machine_count"`
	ConfiguredCPUs          uint64    `json:"configured_cpus" yaml:"configured_cpus"`
	ConfiguredMemoryBytes   uint64    `json:"configured_memory_bytes" yaml:"configured_memory_bytes"`
	MeasuredMemoryBytes     uint64    `json:"measured_memory_bytes" yaml:"measured_memory_bytes"`
	UnknownMemoryCount      int       `json:"unknown_memory_count" yaml:"unknown_memory_count"`
	ReservationBytes        uint64    `json:"reservation_bytes" yaml:"reservation_bytes"`
	SavedStateBytes         uint64    `json:"saved_state_bytes" yaml:"saved_state_bytes"`
	SavedStatePhysicalBytes uint64    `json:"saved_state_physical_bytes" yaml:"saved_state_physical_bytes"`
	UnknownSavedStateCount  uint64    `json:"unknown_saved_state_count" yaml:"unknown_saved_state_count"`
}

// CloneSource identifies the base publication and disk capture a machine was cloned from.
type CloneSource struct {
	PublicationID        string `json:"publication_id" yaml:"publication_id"`
	CandidateID          string `json:"candidate_id" yaml:"candidate_id"`
	GenerationID         string `json:"generation_id" yaml:"generation_id"`
	SealID               string `json:"seal_id" yaml:"seal_id"`
	BootstrapImageSHA256 string `json:"bootstrap_image_sha256" yaml:"bootstrap_image_sha256"`
}

// StorageResources reports space in a provider-owned machine storage pool.
type StorageResources struct {
	TotalBytes uint64
	UsedBytes  uint64
}

// BaseSummary carries optional cached base-freshness evidence on machine and fleet views.
type BaseSummary struct {
	LastSuccessfulCheck *time.Time `json:"last_successful_check,omitempty" yaml:"last_successful_check,omitempty"`
	OperationID         string     `json:"operation_id,omitempty" yaml:"operation_id,omitempty"`
	RefreshOutcome      string     `json:"refresh_outcome,omitempty" yaml:"refresh_outcome,omitempty"`
	GenerationID        string     `json:"generation_id" yaml:"generation_id"`
	SourceKind          string     `json:"source_kind" yaml:"source_kind"`
	State               string     `json:"state" yaml:"state"`
	Parent              string     `json:"parent,omitempty" yaml:"parent,omitempty"`
	RefreshedAt         *time.Time `json:"refreshed_at,omitempty" yaml:"refreshed_at,omitempty"`
	RepositoryCount     int        `json:"repository_count" yaml:"repository_count"`
	Changed             int        `json:"changed" yaml:"changed"`
	Unavailable         int        `json:"unavailable" yaml:"unavailable"`
	CheckedAt           *time.Time `json:"checked_at,omitempty" yaml:"checked_at,omitempty"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
	SwVersion           string     `json:"sw_version,omitempty" yaml:"sw_version,omitempty"`
	DatabasePolicy      string     `json:"database_policy,omitempty" yaml:"database_policy,omitempty"`
	DataLoadedAt        *time.Time `json:"data_loaded_at,omitempty" yaml:"data_loaded_at,omitempty"`
	DataCapturedAt      *time.Time `json:"data_captured_at,omitempty" yaml:"data_captured_at,omitempty"`
}

// RememberedVersion formats a cached guest Forge version with its sync age and drift marker.
func RememberedVersion(version, verifiedAt string, drift bool, now time.Time) string {
	at, err := time.Parse(time.RFC3339, verifiedAt)
	if version == "" || err != nil {
		return version
	}
	age := now.Sub(at)
	ago := "just now"
	switch {
	case age >= 48*time.Hour:
		ago = fmt.Sprintf("%dd ago", int(age.Hours()/24))
	case age >= time.Hour:
		ago = fmt.Sprintf("%dh ago", int(age.Hours()))
	case age >= time.Minute:
		ago = fmt.Sprintf("%dm ago", int(age.Minutes()))
	}
	if drift {
		return version + " (drift, synced " + ago + ")"
	}
	return version + " (synced " + ago + ")"
}
