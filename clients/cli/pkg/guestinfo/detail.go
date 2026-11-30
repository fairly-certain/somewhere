// Package guestinfo defines pure, org-neutral guest observation DTOs and
// formatting helpers shared by thin UI consumers (CLI, dashboard) and guest tools.
package guestinfo

// DatabaseState reports the guest database mode and slice freshness marker.
type DatabaseState struct {
	Known   bool   `json:"known"`
	Mode    string `json:"mode"`
	Ready   bool   `json:"ready"`
	Tenant  string `json:"tenant,omitempty"`
	Fetched string `json:"fetched,omitempty"`
	Age     string `json:"age,omitempty"`
}

// RepositoryStatus reports one checkout's branch, commit and working-tree delta.
type RepositoryStatus struct {
	Path    string `json:"path" yaml:"path"`
	Present bool   `json:"present" yaml:"present"`
	Branch  string `json:"branch,omitempty" yaml:"branch,omitempty"`
	Commit  string `json:"commit,omitempty" yaml:"commit,omitempty"`
	Changed int    `json:"changed" yaml:"changed"`
}

// Source states a running component can report relative to its checkout.
const (
	SourceCurrent = "current"
	SourceStale   = "stale"
	SourceUnknown = "unknown"
)

// SourceRepository is one input repository's commit and uncommitted-change fingerprint.
type SourceRepository struct {
	Path    string `json:"path" yaml:"path"`
	Commit  string `json:"commit" yaml:"commit"`
	Changes string `json:"changes,omitempty" yaml:"changes,omitempty"`
}

// SourceRecord records what one build or start of a component read.
type SourceRecord struct {
	Component    string             `json:"component"`
	Basis        string             `json:"basis"`
	At           string             `json:"at"`
	BuiltAt      string             `json:"built_at,omitempty"`
	Repositories []SourceRepository `json:"repositories"`
}

// ComponentSource compares what a running component was started from with its checkout now.
type ComponentSource struct {
	State        string             `json:"state" yaml:"state"`
	Basis        string             `json:"basis" yaml:"basis"`
	StartedAt    string             `json:"started_at,omitempty" yaml:"started_at,omitempty"`
	BuiltAt      string             `json:"built_at,omitempty" yaml:"built_at,omitempty"`
	Reasons      []string           `json:"reasons,omitempty" yaml:"reasons,omitempty"`
	Repositories []SourceRepository `json:"repositories,omitempty" yaml:"repositories,omitempty"`
}

// ComponentStatus reports one guest listener or service component.
type ComponentStatus struct {
	Name    string           `json:"name" yaml:"name"`
	Port    int              `json:"port" yaml:"port"`
	Running bool             `json:"running" yaml:"running"`
	PID     int              `json:"pid,omitempty" yaml:"pid,omitempty"`
	URL     string           `json:"url,omitempty" yaml:"url,omitempty"`
	Source  *ComponentSource `json:"source,omitempty" yaml:"source,omitempty"`
}

// Status summarizes a running guest's session, components, repositories and memory.
type Status struct {
	Machine       string             `json:"machine" yaml:"machine"`
	Ticket        string             `json:"ticket,omitempty" yaml:"ticket,omitempty"`
	TmuxRunning   bool               `json:"tmux_running" yaml:"tmux_running"`
	TmuxWindows   []string           `json:"tmux_windows" yaml:"tmux_windows"`
	Components    []ComponentStatus  `json:"components" yaml:"components"`
	Repositories  []RepositoryStatus `json:"repositories" yaml:"repositories"`
	MemoryTotalMB int                `json:"memory_total_mb" yaml:"memory_total_mb"`
	MemoryAvailMB int                `json:"memory_available_mb" yaml:"memory_available_mb"`
}

// Detail combines a guest's status summary with its full repository list and database state.
type Detail struct {
	ProvisionStage string             `json:"provision_stage,omitempty"`
	Status         Status             `json:"status"`
	Repositories   []RepositoryStatus `json:"repositories"`
	Database       DatabaseState      `json:"database"`
}
