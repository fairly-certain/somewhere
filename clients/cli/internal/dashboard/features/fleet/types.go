package fleetview

import (
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capacity"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
)

// Host read statuses shown in the fleet dashboard.
const (
	StatusOK          = "ok"
	StatusUnreachable = "unreachable"
	StatusNoSomewhere = "no-somewhere"
	StatusProvider    = "provider"
	StatusEmpty       = "empty"
)

// Supported fleet dashboard action verbs.
const (
	ActionWake  = "wake"
	ActionSleep = "sleep"
	ActionKill  = "kill"
	ActionAdopt = "adopt"
)

// Data sources emitted on dashboard snapshots and HTTP responses.
const (
	SourceLive = "live"
	SourceDemo = "demo"
)

// Snapshot is the fleet dashboard's view across all known hosts.
type Snapshot struct {
	Source      string    `json:"source,omitempty" yaml:"source,omitempty"`
	Revision    string    `json:"revision,omitempty" yaml:"revision,omitempty"`
	GeneratedAt time.Time `json:"generated_at" yaml:"generated_at"`
	Hosts       []Host    `json:"hosts" yaml:"hosts"`
	Issues      []Issue   `json:"issues,omitempty" yaml:"issues,omitempty"`
}

// Host is one Forge host and the machines its daemon reports.
type Host struct {
	Resources   *capacity.Report `json:"resources,omitempty" yaml:"resources,omitempty"`
	Source      string           `json:"source,omitempty" yaml:"source,omitempty"`
	Name        string           `json:"name" yaml:"name"`
	Local       bool             `json:"local" yaml:"local"`
	Backend     string           `json:"backend,omitempty" yaml:"backend,omitempty"`
	OS          string           `json:"os,omitempty" yaml:"os,omitempty"`
	Arch        string           `json:"arch,omitempty" yaml:"arch,omitempty"`
	SwVersion   string           `json:"sw_version,omitempty" yaml:"sw_version,omitempty"`
	Gateway     string           `json:"gateway,omitempty" yaml:"gateway,omitempty"`
	CollectedAt time.Time        `json:"collected_at" yaml:"collected_at"`
	Elapsed     string           `json:"elapsed,omitempty" yaml:"elapsed,omitempty"`
	Warning     string           `json:"warning,omitempty" yaml:"warning,omitempty"`
	Error       string           `json:"error,omitempty" yaml:"error,omitempty"`
	Status      string           `json:"status,omitempty" yaml:"status,omitempty"`
	Hint        string           `json:"hint,omitempty" yaml:"hint,omitempty"`
	Machines    []Machine        `json:"machines" yaml:"machines"`
}

// Usable reports whether the host answered with a snapshot.
func (h Host) Usable() bool { return h.Error == "" }

// Counts summarizes machine states for a host header.
type Counts struct {
	Running int
	Stopped int
	Other   int
}

// Count tallies machine states for one host.
func (h Host) Count() Counts {
	var counts Counts
	for _, m := range h.Machines {
		switch m.State {
		case "running":
			counts.Running++
		case "stopped":
			counts.Stopped++
		default:
			counts.Other++
		}
	}
	return counts
}

// Machine is the dashboard's view of one machine on one host.
type Machine struct {
	BaseSummary          *guestinfo.BaseSummary      `json:"base_summary,omitempty" yaml:"base_summary,omitempty"`
	Resources            *guestinfo.MachineResources `json:"resources,omitempty" yaml:"resources,omitempty"`
	CloneSource          *guestinfo.CloneSource      `json:"clone_source,omitempty" yaml:"clone_source,omitempty"`
	Name                 string                      `json:"name" yaml:"name"`
	Provider             string                      `json:"provider,omitempty" yaml:"provider,omitempty"`
	Context              string                      `json:"context,omitempty" yaml:"context,omitempty"`
	State                string                      `json:"state" yaml:"state"`
	Title                string                      `json:"title,omitempty" yaml:"title,omitempty"`
	Ticket               string                      `json:"ticket,omitempty" yaml:"ticket,omitempty"`
	Address              string                      `json:"address,omitempty" yaml:"address,omitempty"`
	SwVersion            string                      `json:"sw_version,omitempty" yaml:"sw_version,omitempty"`
	VersionStatus        string                      `json:"version_status,omitempty" yaml:"version_status,omitempty"`
	ForgeVerifiedAt      string                      `json:"forge_verified_at,omitempty" yaml:"forge_verified_at,omitempty"`
	SwDrift              bool                        `json:"sw_drift,omitempty" yaml:"sw_drift,omitempty"`
	GuestUpdateAvailable bool                        `json:"guest_update_available,omitempty" yaml:"guest_update_available,omitempty"`
	Idle                 string                      `json:"idle,omitempty" yaml:"idle,omitempty"`
	IdleReason           string                      `json:"idle_reason,omitempty" yaml:"idle_reason,omitempty"`
	SleepAction          string                      `json:"sleep_action,omitempty" yaml:"sleep_action,omitempty"`
	FrontendURL          string                      `json:"frontend_url,omitempty" yaml:"frontend_url,omitempty"`
	MISURL               string                      `json:"mis_url,omitempty" yaml:"mis_url,omitempty"`
	SSH                  string                      `json:"ssh,omitempty" yaml:"ssh,omitempty"`
	Health               *Health                     `json:"health,omitempty" yaml:"health,omitempty"`
	Stuck                bool                        `json:"stuck,omitempty" yaml:"stuck,omitempty"`
	StuckFor             string                      `json:"stuck_for,omitempty" yaml:"stuck_for,omitempty"`
	Unaccounted          bool                        `json:"unaccounted,omitempty" yaml:"unaccounted,omitempty"`
}

// Target qualifies a machine by provider when known.
func (m Machine) Target() string {
	if m.Provider == "" {
		return m.Name
	}
	return m.Provider + "/" + m.Name
}

// CanSleep reports whether the dashboard may offer a sleep action.
func (m Machine) CanSleep() bool {
	return m.State == "running" && m.Name != "base"
}

// CanWake reports whether the dashboard may offer a wake action.
func (m Machine) CanWake() bool {
	return (m.State == "stopped" || m.State == "suspended") && m.Name != "base"
}

// Health summarizes in-guest stack status and top processes.
type Health struct {
	API           string       `json:"api,omitempty" yaml:"api,omitempty"`
	Frontend      string       `json:"frontend,omitempty" yaml:"frontend,omitempty"`
	Tmux          bool         `json:"tmux" yaml:"tmux"`
	MemoryUsedMB  int          `json:"memory_used_mb,omitempty" yaml:"memory_used_mb,omitempty"`
	MemoryTotalMB int          `json:"memory_total_mb,omitempty" yaml:"memory_total_mb,omitempty"`
	Branch        string       `json:"branch,omitempty" yaml:"branch,omitempty"`
	Error         string       `json:"error,omitempty" yaml:"error,omitempty"`
	Top           []TopProcess `json:"top,omitempty" yaml:"top,omitempty"`
}

// TopProcess is one heavy guest process rendered in the dashboard.
type TopProcess struct {
	PID     int     `json:"pid" yaml:"pid"`
	Command string  `json:"command" yaml:"command"`
	Role    string  `json:"role,omitempty" yaml:"role,omitempty"`
	RSSMB   int     `json:"rss_mb" yaml:"rss_mb"`
	CPU     float64 `json:"cpu_percent" yaml:"cpu_percent"`
}

// ActionResult reports the outcome of a dashboard machine action.
type ActionResult struct {
	Host    string `json:"host" yaml:"host"`
	Machine string `json:"machine" yaml:"machine"`
	Action  string `json:"action" yaml:"action"`
	PID     int    `json:"pid,omitempty" yaml:"pid,omitempty"`
	State   string `json:"state,omitempty" yaml:"state,omitempty"`
	Changed bool   `json:"changed" yaml:"changed"`
	Detail  string `json:"detail,omitempty" yaml:"detail,omitempty"`
}
