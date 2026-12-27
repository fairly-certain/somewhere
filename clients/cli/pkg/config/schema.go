package config

import (
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// Config contains non-secret Forge settings.
type Config struct {
	Backend          string                          `yaml:"backend" json:"backend"`
	Paths            Paths                           `yaml:"paths" json:"paths"`
	Editor           string                          `yaml:"editor" json:"editor"`
	OpenAction       string                          `yaml:"open_action" json:"open_action"`
	GitLab           GitLab                          `yaml:"gitlab" json:"gitlab"`
	Ports            Ports                           `yaml:"ports" json:"ports"`
	Concurrency      Concurrency                     `yaml:"concurrency" json:"concurrency"`
	Database         Database                        `yaml:"database" json:"database"`
	Toolchain        Toolchain                       `yaml:"toolchain" json:"toolchain"`
	Gateway          Gateway                         `yaml:"gateway" json:"gateway"`
	AWS              AWS                             `yaml:"aws" json:"aws"`
	VPN              VPN                             `yaml:"vpn" json:"vpn"`
	Accounts         Accounts                        `yaml:"accounts" json:"accounts"`
	Network          Network                         `yaml:"network" json:"network"`
	Machines         Machines                        `yaml:"machines" json:"machines"`
	Firecracker      Firecracker                     `yaml:"firecracker" json:"firecracker"`
	Apple            Apple                           `yaml:"apple" json:"apple"`
	Fleet            Fleet                           `yaml:"fleet" json:"fleet"`
	Dashboard        Dashboard                       `yaml:"dashboard" json:"dashboard"`
	Extensions       Extensions                      `yaml:"extensions" json:"extensions"`
	Updates          Updates                         `yaml:"updates" json:"updates"`
	BundleRegistries map[string]BundleRegistryConfig `yaml:"bundle_registries,omitempty" json:"bundle_registries,omitempty"`
	Bundles          map[string]BundleDesiredConfig  `yaml:"bundles,omitempty" json:"bundles,omitempty"`
	Destinations     map[string]DestinationOverride  `yaml:"destinations,omitempty" json:"destinations,omitempty"`
	DefaultContext   string                          `yaml:"default_context,omitempty" json:"default_context,omitempty"`
	Contexts         map[string]ContextConfig        `yaml:"contexts,omitempty" json:"contexts,omitempty"`
}

// ContextVpnConfig configures per-context VPN settings (`contexts.<name>.vpn`).
type ContextVpnConfig struct {
	Mode    string `yaml:"mode,omitempty" json:"mode,omitempty"`
	Profile string `yaml:"profile,omitempty" json:"profile,omitempty"`
}

// ContextIntegrationsConfig configures per-context external integration overrides
// (`contexts.<name>.integrations`).
type ContextIntegrationsConfig struct {
	GitLabSSHBaseURL string `yaml:"gitlab_ssh_base_url,omitempty" json:"gitlab_ssh_base_url,omitempty"`
	GitLabURL        string `yaml:"gitlab_url,omitempty" json:"gitlab_url,omitempty"`
	YouTrackBaseURL  string `yaml:"youtrack_base_url,omitempty" json:"youtrack_base_url,omitempty"`
	YouTrackServer   string `yaml:"youtrack_server,omitempty" json:"youtrack_server,omitempty"`
	JenkinsURL       string `yaml:"jenkins_url,omitempty" json:"jenkins_url,omitempty"`
	RegistryURL      string `yaml:"registry_url,omitempty" json:"registry_url,omitempty"`
	AWSProfile       string `yaml:"aws_profile,omitempty" json:"aws_profile,omitempty"`
	AWSSourceProfile string `yaml:"aws_source_profile,omitempty" json:"aws_source_profile,omitempty"`
	AWSRegion        string `yaml:"aws_region,omitempty" json:"aws_region,omitempty"`
	GCPAccount       string `yaml:"gcp_account,omitempty" json:"gcp_account,omitempty"`
	GCPConfigDir     string `yaml:"gcp_config_dir,omitempty" json:"gcp_config_dir,omitempty"`
	URLDomain        string `yaml:"url_domain,omitempty" json:"url_domain,omitempty"`
	EnvFile          string `yaml:"env_file,omitempty" json:"env_file,omitempty"`
	GuestUser        string `yaml:"guest_user,omitempty" json:"guest_user,omitempty"`
}

// ContextConfig configures one named workspace context under `contexts:` in forge.yaml.
type ContextConfig struct {
	Blueprint         string                         `yaml:"blueprint,omitempty" json:"blueprint,omitempty"`
	Directory         string                         `yaml:"directory,omitempty" json:"directory,omitempty"`
	Directories       []string                       `yaml:"directories,omitempty" json:"directories,omitempty"`
	VPN               ContextVpnConfig               `yaml:"vpn,omitempty" json:"vpn,omitempty"`
	Providers         []string                       `yaml:"providers,omitempty" json:"providers,omitempty"`
	BundlesLock       string                         `yaml:"bundles_lock,omitempty" json:"bundles_lock,omitempty"`
	Bundles           map[string]BundleDesiredConfig `yaml:"bundles,omitempty" json:"bundles,omitempty"`
	AccountsNamespace string                         `yaml:"accounts_namespace,omitempty" json:"accounts_namespace,omitempty"`
	Destinations      []string                       `yaml:"destinations,omitempty" json:"destinations,omitempty"`
	Integrations      *ContextIntegrationsConfig     `yaml:"integrations,omitempty" json:"integrations,omitempty"`
	WorkspaceDir      string                         `yaml:"workspace_dir,omitempty" json:"workspace_dir,omitempty"`
	IdleProbePorts    []uint16                       `yaml:"idle_probe_ports,omitempty" json:"idle_probe_ports,omitempty"`
}

// Updates is the release channel and schedule of the host updater, as forged reads it from
// core/config's updates section. Empty values are the defaults: the stable channel, a
// check every 15 minutes, the release channel's own manifest, and no idle auto-apply.
type Updates struct {
	// Channel is stable, beta, canary or local; empty means stable.
	Channel string `yaml:"channel" json:"channel"`
	// ManifestURL is an https:// or file:/// URL of the release channel's mirror or manifest.
	ManifestURL string `yaml:"manifest_url" json:"manifest_url"`
	// CheckInterval is how often the daemon checks for an update, as a duration such as 15m;
	// 0 turns the check off and empty means 15m.
	CheckInterval string `yaml:"check_interval" json:"check_interval"`
	// IdleAutoApply lets the host updater apply a staged release once the daemon is idle.
	IdleAutoApply bool `yaml:"idle_auto_apply" json:"idle_auto_apply"`
	// ExperimentalConvergence enables the fleet convergence verbs on this host.
	ExperimentalConvergence bool `yaml:"experimental_convergence" json:"experimental_convergence"`
	// LiveConvergence switches fleet convergence from dry-run to the live five-wave executor
	// when ExperimentalConvergence is also enabled.
	LiveConvergence bool `yaml:"live_convergence" json:"live_convergence"`
	// AllowDevSigners lists OpenSSH SHA-256 fingerprints ("SHA256:...") permitted to verify
	// sw-dev-release signatures on local-channel manifests. Empty rejects all dev signers.
	AllowDevSigners []string `yaml:"allow_dev_signers,omitempty" json:"allow_dev_signers,omitempty"`
}

// CheckIntervalDuration parses Updates.CheckInterval: 15m when empty, 0 when the check is
// off, and an error for less than a minute or a value that is not a duration.
func (u Updates) CheckIntervalDuration() (time.Duration, error) {
	value := strings.TrimSpace(u.CheckInterval)
	switch value {
	case "":
		return 15 * time.Minute, nil
	case "0":
		return 0, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed < time.Minute {
		return 0, clierror.New("SW_CONFIG_VALIDATION_FAILED", "updates.check_interval must be 0 or a duration of at least a minute such as 15m")
	}
	return parsed, nil
}

// Extensions is what forged gives an installed bundle (K4).
type Extensions struct {
	Untrusted UntrustedCeilings `yaml:"untrusted" json:"untrusted"`
}

// UntrustedCeilings are the most an untrusted bundle's manifest may ask for: memory in MiB,
// CPU in per cent of one CPU, and processes. Zero is forged's default ceiling.
type UntrustedCeilings struct {
	MemoryMiB  int `yaml:"memory_mib" json:"memory_mib"`
	CPUPercent int `yaml:"cpu_percent" json:"cpu_percent"`
	Tasks      int `yaml:"tasks" json:"tasks"`
}

// Firecracker selects the local checked runtime and resources for new published clones.
type Firecracker struct {
	ImportedBaseGenerations []string        `yaml:"imported_base_generations" json:"imported_base_generations"`
	ImportedMachineIDs      []string        `yaml:"imported_machine_ids" json:"imported_machine_ids"`
	Base                    FirecrackerBase `yaml:"base" json:"base"`
	Socket                  string          `yaml:"socket" json:"socket"`
	CPUs                    int             `yaml:"cpus" json:"cpus"`
	MemoryMiB               int             `yaml:"memory_mib" json:"memory_mib"`
	HostAddress             string          `yaml:"host_address" json:"host_address"`
}

// FirecrackerBase selects explicit imported bootstrap artifacts and complete
// storage for a new public application base. Empty digests require host setup.
type FirecrackerBase struct {
	FreshnessExpiry  string `yaml:"freshness_expiry" json:"freshness_expiry"`
	ImageSHA256      string `yaml:"image_sha256" json:"image_sha256"`
	KernelSHA256     string `yaml:"kernel_sha256" json:"kernel_sha256"`
	VMMSHA256        string `yaml:"vmm_sha256" json:"vmm_sha256"`
	RootGiB          int    `yaml:"root_gib" json:"root_gib"`
	DatabaseGiB      int    `yaml:"database_gib" json:"database_gib"`
	ContainersGiB    int    `yaml:"containers_gib" json:"containers_gib"`
	Companion        string `yaml:"companion" json:"companion"`
	ProvisionArchive string `yaml:"provision_archive,omitempty" json:"provision_archive,omitempty"`
	CredentialFile   string `yaml:"credential_file,omitempty" json:"credential_file,omitempty"`
}

func (b FirecrackerBase) FreshnessDuration() (time.Duration, error) {
	if b.FreshnessExpiry == "" {
		return time.Hour, nil
	}
	d, err := time.ParseDuration(b.FreshnessExpiry)
	if err != nil || d <= 0 {
		return 0, clierror.New("SW_CONFIG_VALIDATION_FAILED", "firecracker.base.freshness_expiry must be a positive Go duration")
	}
	return d, nil
}

// Apple configures persistent Apple container machines on a macOS host. The
// image is an immutable toolchain baseline, not a snapshot of a working base.
type Apple struct {
	Image string `yaml:"image" json:"image"`
	CPUs  int    `yaml:"cpus" json:"cpus"`
}

// Fleet is how forge fleet and the dashboard name this host. The other hosts are the
// enrolled daemons whose machines the catalogue Views replicate.
type Fleet struct {
	// LocalName labels this host in fleet output; empty means the short hostname.
	LocalName string `yaml:"local_name" json:"local_name"`
	// Port is where forged --tailnet serves its peer routes on the host node's tailnet
	// addresses.
	Port int `yaml:"port" json:"port"`
}

// Dashboard configures forge dashboard.
type Dashboard struct {
	Listen  string `yaml:"listen" json:"listen"`   // host:port; keep it loopback and expose with tailscale serve
	Refresh string `yaml:"refresh" json:"refresh"` // Go duration for the browser poll and snapshot cache
	// Open launches the default browser when the dashboard starts and a browser is available.
	Open bool `yaml:"open" json:"open"`
	// Tailnet also listens on the Tailscale network with tsnet as TailnetHostname.
	Tailnet         bool   `yaml:"tailnet" json:"tailnet"`
	TailnetHostname string `yaml:"tailnet_hostname" json:"tailnet_hostname"`
}

// RefreshDuration parses Dashboard.Refresh; zero means the server default.
func (d Dashboard) RefreshDuration() (time.Duration, error) {
	value := strings.TrimSpace(d.Refresh)
	if value == "" {
		return 0, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return 0, clierror.New("SW_CONFIG_VALIDATION_FAILED", "dashboard.refresh must be a positive duration such as 10s")
	}
	return parsed, nil
}

// Machines holds the idle policy the daemon's idle sweep applies to running machines.
type Machines struct {
	// IdleTimeout is a Go duration such as "30m"; "0" disables the policy.
	IdleTimeout string `yaml:"idle_timeout" json:"idle_timeout"`
	// MemoryMiB caps each ticket machine through its provider's per-machine
	// limit (Apple container and Firecracker all apply one), so one runaway
	// process cannot push the shared VM into a global out-of-memory condition.
	// 0 leaves machines uncapped; base is never capped.
	MemoryMiB int `yaml:"memory_mib" json:"memory_mib"`
	// MirrorRefresh is how often forged refreshes the host's Git mirrors, a Go
	// duration of at least a minute such as "15m"; "0" turns the schedule off.
	MirrorRefresh string `yaml:"mirror_refresh" json:"mirror_refresh"`
}

// MirrorRefreshDuration parses MirrorRefresh; zero means no schedule.
func (m Machines) MirrorRefreshDuration() (time.Duration, error) {
	value := strings.TrimSpace(m.MirrorRefresh)
	if value == "" || value == "0" {
		return 0, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed < time.Minute {
		return 0, clierror.New("SW_CONFIG_VALIDATION_FAILED", "machines.mirror_refresh must be a duration of at least 1m such as 15m, or 0 to turn the schedule off")
	}
	return parsed, nil
}

// IdleDuration parses IdleTimeout; zero means the policy is disabled.
func (m Machines) IdleDuration() (time.Duration, error) {
	value := strings.TrimSpace(m.IdleTimeout)
	if value == "" || value == "0" || value == "off" {
		return 0, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed < 0 {
		return 0, clierror.New("SW_CONFIG_VALIDATION_FAILED", "machines.idle_timeout must be a duration such as 30m, or 0 to disable")
	}
	return parsed, nil
}

// Gateway configures the fallback route through the Mac VPN for Linux hosts.
type Gateway struct {
	MacSSHTarget string `yaml:"mac_ssh_target" json:"mac_ssh_target"`
	SocksPort    int    `yaml:"socks_port" json:"socks_port"`
}

// VPNPool configures synthetic address pool eviction and warning thresholds.
type VPNPool struct {
	// Eviction is lru (reclaim idle entries past DNS TTL floor) or none.
	Eviction string `yaml:"eviction" json:"eviction"`
	// WarnPercent is the utilisation percentage (1-100) at which health warns.
	WarnPercent int `yaml:"warn_percent" json:"warn_percent"`
}

// VPN configures how Forge interacts with a work VPN (none, external, or managed).
type VPN struct {
	// Mode is none (no VPN), external (host-managed corporate VPN probed for reachability)
	// or managed (Forge-managed split-tunnel gateway). Empty infers managed when placement
	// is set, for configurations written before mode existed.
	Mode string `yaml:"mode" json:"mode"`
	// Placement is remote (a cloud machine), local (a machine on this computer) or
	// native (a process on this computer). Used when mode is managed.
	Placement string `yaml:"placement" json:"placement"`
	// RemoteTarget overrides the cloud gateway's Tailscale DNS name.
	RemoteTarget string `yaml:"remote_target" json:"remote_target"`
	// SyntheticPrefix overrides the synthetic IPv4 CIDR (/16 to /24 inside 198.18.0.0/15).
	SyntheticPrefix string `yaml:"synthetic_prefix" json:"synthetic_prefix"`
	// Guards controls /etc/resolver guard scope: strict-only, all or off.
	Guards string `yaml:"guards" json:"guards"`
	// RulesFile names the hostname rules YAML file; empty uses the repository default when present.
	RulesFile string `yaml:"rules_file" json:"rules_file"`
	// Pool tunes synthetic address pool eviction and warning thresholds.
	Pool VPNPool `yaml:"pool" json:"pool"`
	// ProbeTargets lists host:port endpoints probed in external and managed reachability checks.
	ProbeTargets []string `yaml:"probe_targets" json:"probe_targets"`
	// TailnetShare controls whether native mode joins Tailscale via tsnet (true by default; false runs local-only loopback mode).
	TailnetShare bool `yaml:"tailnet_share" json:"tailnet_share"`
	// LocalDNSAddr overrides the local loopback DNS address when tailnet_share is false (default 127.0.0.1:5353).
	LocalDNSAddr string `yaml:"local_dns_addr" json:"local_dns_addr"`
}

// EffectiveMode resolves vpn.mode, preserving legacy configurations that only set placement.
func (v VPN) EffectiveMode() string {
	if v.Mode != "" {
		return v.Mode
	}
	if v.Placement != "" {
		return "managed"
	}
	return "none"
}

// Accounts chooses where Forge keeps the credentials of external accounts, such as
// GitLab and Jenkins tokens. Credentials themselves are never configuration.
type Accounts struct {
	// Store is keychain (the login Keychain) or 1password (the op CLI).
	Store string `yaml:"store" json:"store"`
	// OPVault is the 1Password vault Forge's items live in.
	OPVault string `yaml:"op_vault" json:"op_vault"`
}

// AWS selects one temporary profile and its host-independent authentication source.
type AWS struct {
	Profile         string   `yaml:"profile" json:"profile"`
	SourceProfile   string   `yaml:"source_profile" json:"source_profile"`
	Region          string   `yaml:"region" json:"region"`
	SourceSSH       string   `yaml:"source_ssh" json:"source_ssh"`
	CredentialsFile string   `yaml:"credentials_file" json:"credentials_file"`
	LoginCommand    []string `yaml:"login_command" json:"login_command"`
	SyncOnProvision bool     `yaml:"sync_on_provision" json:"sync_on_provision"`
}

// Network lists the company endpoints whose reachability decides the route.
type Network struct {
	ProGetProbeURL string `yaml:"proget_probe_url" json:"proget_probe_url"`
	GitLabSSHHost  string `yaml:"gitlab_ssh_host" json:"gitlab_ssh_host"`
	GitLabSSHPort  int    `yaml:"gitlab_ssh_port" json:"gitlab_ssh_port"`
	CABundlePath   string `yaml:"ca_bundle_path" json:"ca_bundle_path"`
	PropagateProxy bool   `yaml:"propagate_proxy" json:"propagate_proxy"`
}

type Paths struct {
	StackDir string `yaml:"stack_dir" json:"stack_dir"`
	// EnvFile is the host copy of somewhere/.env (Jenkins and QA database credentials).
	EnvFile string `yaml:"env_file" json:"env_file"`
}

type GitLab struct {
	SSHBaseURL string `yaml:"ssh_base_url" json:"ssh_base_url"`
	// MirrorURL is the base URL of the host's read-only Git mirrors (docs/machines/git-mirror.md);
	// empty lets the guest use git://<host alias>, off turns the mirror off.
	MirrorURL string `yaml:"mirror_url" json:"mirror_url"`
}

type Ports struct {
	Frontend int `yaml:"frontend" json:"frontend"`
}

type Concurrency struct {
	Repositories int `yaml:"repositories" json:"repositories"`
}

type Database struct {
	Host          string `yaml:"host" json:"host"`
	Port          int    `yaml:"port" json:"port"`
	Name          string `yaml:"name" json:"name"`
	User          string `yaml:"user" json:"user"`
	LocalHost     string `yaml:"local_host" json:"local_host"`
	LocalPort     int    `yaml:"local_port" json:"local_port"`
	LocalName     string `yaml:"local_name" json:"local_name"`
	LocalUser     string `yaml:"local_user" json:"local_user"`
	LocalPassword string `yaml:"local_password" json:"local_password"`
	Schema        string `yaml:"schema" json:"schema"`
}

type Toolchain struct {
	JavaServices      string   `yaml:"java_services" json:"java_services"`
	JavaServicesExtra []string `yaml:"java_services_extra" json:"java_services_extra"`
	Maven             string   `yaml:"maven" json:"maven"`
	NodeDefault       string   `yaml:"node_default" json:"node_default"`
	NodeExtra         []string `yaml:"node_extra" json:"node_extra"`
	PNPM              string   `yaml:"pnpm" json:"pnpm"`
	Yarn              string   `yaml:"yarn" json:"yarn"`
	Corepack          string   `yaml:"corepack" json:"corepack"`
	AgentBrowser      string   `yaml:"agent_browser" json:"agent_browser"`
	ChromeDevToolsMCP string   `yaml:"chrome_devtools_mcp" json:"chrome_devtools_mcp"`
	// BuildHeadroomMiB is what a guest keeps free of the build ceiling; 0 derives it from the machine size.
	BuildHeadroomMiB int `yaml:"build_headroom_mib" json:"build_headroom_mib"`
	// BuildTimeout bounds one build inside a guest, as a Go duration such as 30m.
	BuildTimeout string `yaml:"build_timeout" json:"build_timeout"`
}

// BuildTimeoutDuration parses BuildTimeout; zero means the runner's default.
func (t Toolchain) BuildTimeoutDuration() (time.Duration, error) {
	value := strings.TrimSpace(t.BuildTimeout)
	if value == "" {
		return 0, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return 0, clierror.New("SW_CONFIG_VALIDATION_FAILED", "toolchain.build_timeout must be a positive duration such as 30m")
	}
	return parsed, nil
}

// BundleRegistryConfig defines one entry under bundle_registries in forge.yaml.
type BundleRegistryConfig struct {
	Kind              string   `yaml:"kind,omitempty" json:"kind,omitempty"`
	URL               string   `yaml:"url" json:"url"`
	BrokerDestination string   `yaml:"broker_destination,omitempty" json:"broker_destination,omitempty"`
	TrustedSigners    []string `yaml:"trusted_signers,omitempty" json:"trusted_signers,omitempty"`
}

// EffectiveKind returns the registry kind, defaulting empty to "oci".
func (r BundleRegistryConfig) EffectiveKind() string {
	if strings.TrimSpace(r.Kind) == "" {
		return "oci"
	}
	return strings.TrimSpace(r.Kind)
}

// BundleDesiredConfig defines one entry under bundles in forge.yaml.
type BundleDesiredConfig struct {
	Registry   string         `yaml:"registry,omitempty" json:"registry,omitempty"`
	Reference  string         `yaml:"reference,omitempty" json:"reference,omitempty"`
	Version    string         `yaml:"version,omitempty" json:"version,omitempty"`
	Trust      string         `yaml:"trust,omitempty" json:"trust,omitempty"`
	AutoUpdate bool           `yaml:"auto_update,omitempty" json:"auto_update,omitempty"`
	Settings   map[string]any `yaml:"settings,omitempty" json:"settings,omitempty"`
}

// EffectiveTrust returns the bundle trust tier, defaulting empty to "untrusted".
func (b BundleDesiredConfig) EffectiveTrust() string {
	if strings.TrimSpace(b.Trust) == "" {
		return "untrusted"
	}
	return strings.TrimSpace(b.Trust)
}

// DestinationOverride configures an HTTPS base URL override for a named broker destination
// under `destinations.<name>` (matching Rust's `[destinations.<name>]` config table).
type DestinationOverride struct {
	Base string `yaml:"base" json:"base"`
}
