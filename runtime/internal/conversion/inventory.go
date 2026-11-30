// Package conversion owns the source evidence and recovery records used when
// moving existing machines between runtimes. Inventory never enters a guest.
package conversion

import "time"

// InventorySchema includes custom-volume snapshots. Schema 1 captures cannot
// establish whether that snapshot history is empty or was never inspected.
const InventorySchema = 2

// Inventory captures all projects, machines and storage on the local Incus
// server. It is source discovery, not proof that guest data has been converted.
// Only explicitly selected non-secret fields reach this record.
type Inventory struct {
	Schema     int       `json:"schema"`
	CapturedAt time.Time `json:"captured_at"`
	Source     string    `json:"source"`
	Server     Server    `json:"server"`
	Projects   []Project `json:"projects"`
	Pools      []Pool    `json:"pools"`
}

type Server struct {
	Name          string `json:"server_name"`
	Version       string `json:"server_version"`
	Kernel        string `json:"kernel"`
	KernelVersion string `json:"kernel_version"`
	Driver        string `json:"driver"`
	DriverVersion string `json:"driver_version"`
}

type Project struct {
	Name     string            `json:"name"`
	Features map[string]string `json:"features"`
	Machines []Machine         `json:"machines"`
	Profiles []Profile         `json:"profiles"`
	Networks []Network         `json:"networks"`
	Volumes  []Volume          `json:"volumes"`
}

type Machine struct {
	Name         string     `json:"name"`
	UUID         string     `json:"uuid"`
	Architecture string     `json:"architecture"`
	Type         string     `json:"type"`
	State        string     `json:"state"`
	Ephemeral    bool       `json:"ephemeral"`
	Stateful     bool       `json:"stateful"`
	CreatedAt    time.Time  `json:"created_at"`
	CPU          string     `json:"cpu_limit"`
	Memory       string     `json:"memory_limit"`
	Profiles     []string   `json:"profiles"`
	Devices      []Device   `json:"devices"`
	Snapshots    []Snapshot `json:"snapshots"`
}

type Device struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Path      string `json:"path,omitempty"`
	Pool      string `json:"pool,omitempty"`
	Source    string `json:"source,omitempty"`
	Size      string `json:"size,omitempty"`
	StateSize string `json:"state_size,omitempty"`
	Network   string `json:"network,omitempty"`
	MAC       string `json:"mac,omitempty"`
	Parent    string `json:"parent,omitempty"`
	ReadOnly  string `json:"readonly,omitempty"`
	Opaque    bool   `json:"source_requires_inspection,omitempty"`
}

type Snapshot struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Stateful  bool      `json:"stateful"`
	Size      int64     `json:"size_bytes"`
	Devices   []Device  `json:"devices"`
}

type Profile struct {
	Name    string   `json:"name"`
	CPU     string   `json:"cpu_limit"`
	Memory  string   `json:"memory_limit"`
	Devices []Device `json:"devices"`
}

type Network struct {
	Name    string            `json:"name"`
	Type    string            `json:"type"`
	Managed bool              `json:"managed"`
	Config  map[string]string `json:"config"`
	UsedBy  []string          `json:"used_by"`
}

type Volume struct {
	Pool        string           `json:"pool"`
	Name        string           `json:"name"`
	Type        string           `json:"type"`
	ContentType string           `json:"content_type"`
	Size        string           `json:"size"`
	UsedBy      []string         `json:"used_by"`
	Snapshots   []VolumeSnapshot `json:"snapshots,omitempty"`
}

// VolumeSnapshot retains source metadata, not a recovery copy. Size is the
// configured limit when supplied by Incus, not the snapshot's measured bytes.
// Empty content type or size remains unknown rather than inheriting live values.
type VolumeSnapshot struct {
	Name        string    `json:"name"`
	ContentType string    `json:"content_type"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Size        string    `json:"size"`
}

type Pool struct {
	Name       string   `json:"name"`
	Driver     string   `json:"driver"`
	Source     string   `json:"source,omitempty"`
	UsedBy     []string `json:"used_by"`
	TotalBytes uint64   `json:"total_bytes"`
	UsedBytes  uint64   `json:"used_bytes"`
}
