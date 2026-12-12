package cli

import (
	"github.com/fairly-certain/somewhere/clients/cli/internal/tui/scriptpicker"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
)

const (
	machineSleepWouldStop = "would-stop"

	machineOpCreate    = "create"
	machineOpProvision = "provision"
	machineOpRefresh   = "refresh"

	syncOutcomeSucceeded    = "succeeded"
	syncOutcomeSkipped      = "skipped"
	syncOutcomeFailed       = "failed"
	syncOutcomeNotAttempted = "not-attempted"
)

type cliHostCheck struct {
	Subject         string `json:"subject,omitempty" yaml:"subject,omitempty"`
	Name            string `json:"name" yaml:"name"`
	Level           string `json:"level" yaml:"level"`
	Message         string `json:"message" yaml:"message"`
	Fix             string `json:"fix,omitempty" yaml:"fix,omitempty"`
	BlocksInventory bool   `json:"-" yaml:"-"`
}

type cliVersionDriftResult struct {
	NetworkSetup   string              `json:"network_setup,omitempty" yaml:"network_setup,omitempty"`
	HostVersion    string              `json:"host_version" yaml:"host_version"`
	Backend        string              `json:"backend,omitempty" yaml:"backend,omitempty"`
	BackendFrom    string              `json:"backend_source,omitempty" yaml:"backend_source,omitempty"`
	Role           string              `json:"role,omitempty" yaml:"role,omitempty"`
	InventoryError string              `json:"inventory_error,omitempty" yaml:"inventory_error,omitempty"`
	BackendError   string              `json:"backend_error,omitempty" yaml:"backend_error,omitempty"`
	Gateway        string              `json:"gateway,omitempty" yaml:"gateway,omitempty"`
	HostChecks     []cliHostCheck      `json:"host_checks,omitempty" yaml:"host_checks,omitempty"`
	AWS            []awsStatus         `json:"aws,omitempty" yaml:"aws,omitempty"`
	Machines       []cliMachineVersion `json:"machines" yaml:"machines"`
	Warnings       []string            `json:"warnings,omitempty" yaml:"warnings,omitempty"`
}

type cliMachineVersion struct {
	Name            string   `json:"name" yaml:"name"`
	Provider        string   `json:"provider,omitempty" yaml:"provider,omitempty"`
	State           string   `json:"state" yaml:"state"`
	Version         string   `json:"version,omitempty" yaml:"version,omitempty"`
	Status          string   `json:"status" yaml:"status"`
	Drift           bool     `json:"drift" yaml:"drift"`
	Available       bool     `json:"available" yaml:"available"`
	VerifiedAt      string   `json:"verified_at,omitempty" yaml:"verified_at,omitempty"`
	Provisioning    string   `json:"provisioning,omitempty" yaml:"provisioning,omitempty"`
	ProvisionedWith any      `json:"provisioned_with,omitempty" yaml:"provisioned_with,omitempty"`
	ProvisionDrift  []string `json:"provision_drift,omitempty" yaml:"provision_drift,omitempty"`
	Builds          string   `json:"builds,omitempty" yaml:"builds,omitempty"`
	BuildFailures   []string `json:"build_failures,omitempty" yaml:"build_failures,omitempty"`
}

type cliResizeResult struct {
	Machine   string `json:"machine" yaml:"machine"`
	MemoryMiB int    `json:"memory_mib" yaml:"memory_mib"`
	Restarted bool   `json:"restarted" yaml:"restarted"`
}

type cliServiceControlResult struct {
	Machine   string `json:"machine" yaml:"machine"`
	Provider  string `json:"provider" yaml:"provider"`
	Component string `json:"component" yaml:"component"`
	Action    string `json:"action" yaml:"action"`
	State     string `json:"state,omitempty" yaml:"state,omitempty"`
	Output    string `json:"output,omitempty" yaml:"output,omitempty"`
}

type cliIsolationResult struct {
	Machine         string `json:"machine" yaml:"machine"`
	PrimaryBranch   string `json:"primary_branch" yaml:"primary_branch"`
	FrontendBranch  string `json:"frontend_branch" yaml:"frontend_branch"`
	ExpectedMarker  string `json:"expected_marker" yaml:"expected_marker"`
	MachineObserved string `json:"machine_observed" yaml:"machine_observed"`
	MacObserved     string `json:"mac_observed" yaml:"mac_observed"`
	Isolated        bool   `json:"isolated" yaml:"isolated"`
}

type cliSSHConfigResult struct {
	Backend  string `json:"backend" yaml:"backend"`
	Needed   bool   `json:"needed" yaml:"needed"`
	Block    string `json:"block,omitempty" yaml:"block,omitempty"`
	Path     string `json:"path,omitempty" yaml:"path,omitempty"`
	Written  bool   `json:"written" yaml:"written"`
	Replaced bool   `json:"replaced,omitempty" yaml:"replaced,omitempty"`
}

type cliSafetyIssue struct {
	Kind       string `json:"kind" yaml:"kind"`
	Repository string `json:"repository,omitempty" yaml:"repository,omitempty"`
	Detail     string `json:"detail" yaml:"detail"`
	Commit     string `json:"commit,omitempty" yaml:"commit,omitempty"`
}

type cliDestructionAnalysis struct {
	Machine      string           `json:"machine" yaml:"machine"`
	Mount        string           `json:"mount" yaml:"mount"`
	Exists       bool             `json:"exists" yaml:"exists"`
	MountPresent bool             `json:"mount_present" yaml:"mount_present"`
	Protected    bool             `json:"protected" yaml:"protected"`
	Repositories int              `json:"repositories_checked" yaml:"repositories_checked"`
	Issues       []cliSafetyIssue `json:"issues" yaml:"issues"`
	Safe         bool             `json:"safe" yaml:"safe"`
}

type cliDestroyOptions struct {
	Force  bool
	Yes    bool
	DryRun bool
}

type cliDestroyResult struct {
	Analysis           cliDestructionAnalysis `json:"analysis" yaml:"analysis"`
	Deleted            bool                   `json:"deleted" yaml:"deleted"`
	DryRun             bool                   `json:"dry_run" yaml:"dry_run"`
	CredentialsRemoved bool                   `json:"credentials_removed,omitempty" yaml:"credentials_removed,omitempty"`
}

type cliRepoSelection struct {
	Path           string `json:"path" yaml:"path"`
	Requested      string `json:"requested" yaml:"requested"`
	Selected       string `json:"selected" yaml:"selected"`
	Commit         string `json:"commit" yaml:"commit"`
	Source         string `json:"source" yaml:"source"`
	RefSource      string `json:"ref_source,omitempty" yaml:"ref_source,omitempty"`
	FallbackReason string `json:"fallback_reason,omitempty" yaml:"fallback_reason,omitempty"`
}

type cliBranchSelection struct {
	Requested      string   `json:"requested" yaml:"requested"`
	Selected       string   `json:"selected" yaml:"selected"`
	Source         string   `json:"source" yaml:"source"`
	RefSource      string   `json:"ref_source,omitempty" yaml:"ref_source,omitempty"`
	FallbackReason string   `json:"fallback_reason,omitempty" yaml:"fallback_reason,omitempty"`
	Count          int      `json:"count" yaml:"count"`
	Repositories   []string `json:"repositories,omitempty" yaml:"repositories,omitempty"`
}

type cliLifecycleResult struct {
	BaseRefresh       any                  `json:"base_refresh,omitempty" yaml:"base_refresh,omitempty"`
	Machine           string               `json:"machine" yaml:"machine"`
	Branch            string               `json:"branch" yaml:"branch"`
	Action            string               `json:"action" yaml:"action"`
	Source            string               `json:"source,omitempty" yaml:"source,omitempty"`
	Seed              string               `json:"seed,omitempty" yaml:"seed,omitempty"`
	Offline           bool                 `json:"offline,omitempty" yaml:"offline,omitempty"`
	Provisioned       bool                 `json:"provisioned" yaml:"provisioned"`
	DryRun            bool                 `json:"dry_run" yaml:"dry_run"`
	CredentialsPushed []string             `json:"credentials_pushed,omitempty" yaml:"credentials_pushed,omitempty"`
	Repositories      []cliRepoSelection   `json:"repositories,omitempty" yaml:"repositories,omitempty"`
	Branches          []cliBranchSelection `json:"branches,omitempty" yaml:"branches,omitempty"`
	Companion         string               `json:"companion,omitempty" yaml:"companion,omitempty"`
	AWS               string               `json:"aws,omitempty" yaml:"aws,omitempty"`
	Provenance        string               `json:"provenance,omitempty" yaml:"provenance,omitempty"`
	MemoryMiB         int                  `json:"memory_mib,omitempty" yaml:"memory_mib,omitempty"`
	Snapshot          string               `json:"snapshot,omitempty" yaml:"snapshot,omitempty"`
	RemovedSnapshots  []string             `json:"removed_snapshots,omitempty" yaml:"removed_snapshots,omitempty"`
	Database          string               `json:"database" yaml:"database"`
	Resumed           []string             `json:"resumed,omitempty" yaml:"resumed,omitempty"`
	Stopped           bool                 `json:"stopped,omitempty" yaml:"stopped,omitempty"`
}

type cliExecOptions struct {
	Machine    string
	Repository string
	Cwd        string
	Command    []string
}

type cliExecPhases struct {
	LocateMS  int64 `json:"locate_ms" yaml:"locate_ms"`
	ProbeMS   int64 `json:"probe_ms" yaml:"probe_ms"`
	CommandMS int64 `json:"command_ms" yaml:"command_ms"`
}

type cliExecResult struct {
	Machine     string        `json:"machine" yaml:"machine"`
	Repository  string        `json:"repository,omitempty" yaml:"repository,omitempty"`
	Cwd         string        `json:"cwd" yaml:"cwd"`
	Command     string        `json:"command" yaml:"command"`
	Arguments   []string      `json:"arguments" yaml:"arguments"`
	Started     bool          `json:"started" yaml:"started"`
	Status      string        `json:"status" yaml:"status"`
	Provider    string        `json:"provider,omitempty" yaml:"provider,omitempty"`
	ExitCode    *int          `json:"exit_code,omitempty" yaml:"exit_code,omitempty"`
	Phases      cliExecPhases `json:"phases" yaml:"phases"`
	FailedPhase string        `json:"failed_phase,omitempty" yaml:"failed_phase,omitempty"`
}

type cliSyncOptions struct {
	DryRun bool
	From   string
}

type cliSyncResult struct {
	Machine         string `json:"machine" yaml:"machine"`
	Version         string `json:"version" yaml:"version"`
	Source          string `json:"source" yaml:"source"`
	Destination     string `json:"destination" yaml:"destination"`
	Verified        bool   `json:"verified" yaml:"verified"`
	BaseFirst       bool   `json:"base_first" yaml:"base_first"`
	DryRun          bool   `json:"dry_run" yaml:"dry_run"`
	UnitsRefreshed  bool   `json:"units_refreshed,omitempty" yaml:"units_refreshed,omitempty"`
	GitLabHostKey   string `json:"gitlab_host_key,omitempty" yaml:"gitlab_host_key,omitempty"`
	Skipped         string `json:"skipped,omitempty" yaml:"skipped,omitempty"`
	PreviousVersion string `json:"previous_version,omitempty" yaml:"previous_version,omitempty"`
	Outcome         string `json:"outcome" yaml:"outcome"`
	Error           string `json:"error,omitempty" yaml:"error,omitempty"`
	Base            string `json:"base,omitempty" yaml:"base,omitempty"`
}

type cliDocsSyncResult struct {
	Machine     string `json:"machine" yaml:"machine"`
	Destination string `json:"destination" yaml:"destination"`
	Bytes       int    `json:"bytes" yaml:"bytes"`
	Updated     bool   `json:"updated" yaml:"updated"`
	AliasFixed  bool   `json:"alias_fixed" yaml:"alias_fixed"`
	BaseFirst   bool   `json:"base_first" yaml:"base_first"`
	DryRun      bool   `json:"dry_run" yaml:"dry_run"`
	Skills      string `json:"skills" yaml:"skills"`
	Skipped     string `json:"skipped,omitempty" yaml:"skipped,omitempty"`
	Outcome     string `json:"outcome" yaml:"outcome"`
	Error       string `json:"error,omitempty" yaml:"error,omitempty"`
}

type cliAgentToolsSyncResult struct {
	Machine string `json:"machine" yaml:"machine"`
	Version string `json:"version" yaml:"version"`
	DryRun  bool   `json:"dry_run" yaml:"dry_run"`
	Outcome string `json:"outcome" yaml:"outcome"`
	Skipped string `json:"skipped,omitempty" yaml:"skipped,omitempty"`
	Error   string `json:"error,omitempty" yaml:"error,omitempty"`
}

type cliRepoSyncResult struct {
	Machine    string `json:"machine" yaml:"machine"`
	Repository string `json:"repository" yaml:"repository"`
	Branch     string `json:"branch" yaml:"branch"`
	Commit     string `json:"commit" yaml:"commit"`
	Bundled    bool   `json:"bundled" yaml:"bundled"`
	Copied     int    `json:"copied" yaml:"copied"`
	Deleted    int    `json:"deleted" yaml:"deleted"`
}

type cliTopResult struct {
	Machine string `json:"machine" yaml:"machine"`
	guestinfo.TopResult
}

type cliKillResult struct {
	Machine string `json:"machine" yaml:"machine"`
	guestinfo.KillResult
}

type cliWorkspaceFolder struct {
	Name string `json:"name"`
	URI  string `json:"uri,omitempty"`
	Path string `json:"path,omitempty"`
}

type cliWorkspace struct {
	Folders []cliWorkspaceFolder `json:"folders"`
}

type cliOpenOptions struct {
	Machine    string
	Repository string
	Editor     string
	Action     string
	All        bool
}

type cliOpenResult struct {
	Machine    string `json:"machine" yaml:"machine"`
	Repository string `json:"repository,omitempty" yaml:"repository,omitempty"`
	Path       string `json:"path" yaml:"path"`
	Remote     string `json:"remote,omitempty" yaml:"remote,omitempty"`
	Editor     string `json:"editor" yaml:"editor"`
	Action     string `json:"action" yaml:"action"`
	Status     string `json:"status" yaml:"status"`
	Command    string `json:"command,omitempty" yaml:"command,omitempty"`
}

type cliScriptTarget struct {
	Machine           string                `json:"machine" yaml:"machine"`
	Repository        string                `json:"repository" yaml:"repository"`
	Path              string                `json:"path" yaml:"path"`
	PackageManager    string                `json:"package_manager" yaml:"package_manager"`
	DependencyState   string                `json:"dependency_state" yaml:"dependency_state"`
	DependencyDetails string                `json:"dependency_details,omitempty" yaml:"dependency_details,omitempty"`
	Scripts           []scriptpicker.Script `json:"scripts" yaml:"scripts"`
}

type cliScriptResult struct {
	Machine         string   `json:"machine" yaml:"machine"`
	Repository      string   `json:"repository" yaml:"repository"`
	Script          string   `json:"script" yaml:"script"`
	Arguments       []string `json:"arguments" yaml:"arguments"`
	PackageManager  string   `json:"package_manager" yaml:"package_manager"`
	DependencyState string   `json:"dependency_state" yaml:"dependency_state"`
	Installed       bool     `json:"installed" yaml:"installed"`
	Status          string   `json:"status" yaml:"status"`
}

type guestPlatform struct {
	OS   string
	Arch string
}

func (p guestPlatform) String() string { return p.OS + "-" + p.Arch }
