package guestinfo

// FactsSchema versions the session-facts document.
const FactsSchema = "sw.session-facts/1"

// Fact group names selectable in a session-facts read.
const (
	GroupIdentity      = "identity"
	GroupCheckout      = "checkout"
	GroupToolchain     = "toolchain"
	GroupListeners     = "listeners"
	GroupReadiness     = "readiness"
	GroupDatabase      = "database"
	GroupConfiguration = "configuration"
)

// FactGroups lists all supported session-facts groups in display order.
var FactGroups = []string{
	GroupIdentity,
	GroupCheckout,
	GroupToolchain,
	GroupListeners,
	GroupReadiness,
	GroupDatabase,
	GroupConfiguration,
}

// FactsOptions selects one repository and subset of fact groups to observe.
type FactsOptions struct {
	Repository string
	Groups     []string
}

// ReadinessProbe records one listening component's HTTP readiness probe result.
type ReadinessProbe struct {
	Component string `json:"component" yaml:"component"`
	Port      int    `json:"port" yaml:"port"`
	Path      string `json:"path" yaml:"path"`
	Status    int    `json:"status" yaml:"status"`
	Ready     bool   `json:"ready" yaml:"ready"`
}

// ConfigFact records one allow-listed public configuration value and its source path.
type ConfigFact struct {
	Name   string `json:"name" yaml:"name"`
	Value  string `json:"value" yaml:"value"`
	Source string `json:"source" yaml:"source"`
}

// FactsIdentity identifies the guest host and binary build that produced the facts.
type FactsIdentity struct {
	Hostname  string `json:"hostname" yaml:"hostname"`
	BootID    string `json:"boot_id" yaml:"boot_id"`
	SwVersion string `json:"sw_version" yaml:"sw_version"`
	SwCommit  string `json:"sw_commit,omitempty" yaml:"sw_commit,omitempty"`
}

// ToolFact records executable resolution in login-shell and direct-exec environments.
type ToolFact struct {
	Name        string `json:"name" yaml:"name"`
	LoginPath   string `json:"login_path" yaml:"login_path"`
	Version     string `json:"version,omitempty" yaml:"version,omitempty"`
	ProcessPath string `json:"process_path" yaml:"process_path"`
}

// FactsFreshness holds per-group fingerprints that invalidate cached facts.
type FactsFreshness struct {
	Boot      string `json:"boot" yaml:"boot"`
	Checkout  string `json:"checkout,omitempty" yaml:"checkout,omitempty"`
	Toolchain string `json:"toolchain" yaml:"toolchain"`
}

// SessionFacts holds structured guest session observations.
type SessionFacts struct {
	Schema        string            `json:"schema" yaml:"schema"`
	CollectedAt   string            `json:"collected_at" yaml:"collected_at"`
	Identity      FactsIdentity     `json:"identity" yaml:"identity"`
	Checkout      *RepositoryStatus `json:"checkout,omitempty" yaml:"checkout,omitempty"`
	Toolchain     []ToolFact        `json:"toolchain" yaml:"toolchain"`
	Components    []ComponentStatus `json:"components" yaml:"components"`
	Database      DatabaseState     `json:"database" yaml:"database"`
	Freshness     FactsFreshness    `json:"freshness" yaml:"freshness"`
	Readiness     []ReadinessProbe  `json:"readiness,omitempty" yaml:"readiness,omitempty"`
	Configuration []ConfigFact      `json:"configuration,omitempty" yaml:"configuration,omitempty"`
	Groups        []string          `json:"groups,omitempty" yaml:"groups,omitempty"`
	Unchecked     []string          `json:"unchecked" yaml:"unchecked"`
}
