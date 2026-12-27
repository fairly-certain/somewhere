package config

import (
	"fmt"
	"slices"
	"strings"
)

// Scope says which side of the host/guest boundary reads a setting.
type Scope string

const (
	ScopeHost  Scope = "host"
	ScopeGuest Scope = "guest"
	ScopeBoth  Scope = "both"
)

// Applies says when a changed value takes effect.
type Applies string

const (
	// AppliesNextRun: the next Somewhere invocation reads the new value.
	AppliesNextRun Applies = "next invocation"
	// AppliesNextRunAndDaemon: the next Somewhere invocation reads it, and swd reads it
	// when it starts.
	AppliesNextRunAndDaemon Applies = "next invocation, and swd when it next starts"
	// AppliesReprovision: guests read it during provisioning, so existing
	// machines keep the old value until they are provisioned again.
	AppliesReprovision Applies = "next machine provisioning; existing machines keep their applied value"
	// AppliesServiceRestart: a long-running Somewhere process (dashboard, gateway)
	// reads it when it starts.
	AppliesServiceRestart Applies = "next start of the long-running command"
)

// Field is the metadata of one configuration setting. The table in fields()
// is the single description of the configuration: environment overrides,
// discovery output, the JSON Schema and key completion are all derived from
// it, so a setting cannot ship with an override but no description.
type Field struct {
	// Key is the dotted YAML path, such as machines.idle_timeout.
	Key string
	// Env is the SOMEWHERE_* variable that overrides the value; empty when none.
	Env string
	// Description says what the setting does, in one or two sentences.
	Description string
	Scope       Scope
	Applies     Applies
	// Sensitive values are never printed: discovery reports their source and
	// whether they are set.
	Sensitive bool
	// ptr returns the field inside cfg: *string, *int, *float64, *bool or *[]string.
	ptr func(cfg *Config) any
}

// Kind reports the value type as the schema and the environment parser see it.
func (f Field) Kind() string {
	switch f.ptr(&Config{}).(type) {
	case *string:
		return "string"
	case *int:
		return "integer"
	case *float64:
		return "number"
	case *bool:
		return "boolean"
	case *[]string:
		return "list"
	default:
		panic("config: field " + f.Key + " has an unsupported type")
	}
}

// Value reads the field from cfg as a plain Go value (string, int, float64, bool or
// []string, never nil for a list).
func (f Field) Value(cfg *Config) any {
	switch target := f.ptr(cfg).(type) {
	case *string:
		return *target
	case *int:
		return *target
	case *float64:
		return *target
	case *bool:
		return *target
	case *[]string:
		if *target == nil {
			return []string{}
		}
		return slices.Clone(*target)
	default:
		panic("config: field " + f.Key + " has an unsupported type")
	}
}

// Format renders the value for a human: lists as comma-separated text, and a
// sensitive value as a marker that says whether it is set.
func (f Field) Format(cfg *Config) string {
	if f.Sensitive {
		if f.isSet(cfg) {
			return "(set, hidden)"
		}
		return "(unset)"
	}
	switch value := f.Value(cfg).(type) {
	case []string:
		return "[" + strings.Join(value, ", ") + "]"
	default:
		return fmt.Sprint(value)
	}
}

func (f Field) isSet(cfg *Config) bool {
	switch value := f.Value(cfg).(type) {
	case string:
		return value != ""
	case int:
		return value != 0
	case float64:
		return value != 0
	case bool:
		return value
	case []string:
		return len(value) > 0
	}
	return false
}

// Fields lists every setting in the order the embedded default file declares
// them. The order is stable so errors name the same variable every time.
func Fields() []Field { return slices.Clone(fieldTable) }

// Lookup finds a field by key.
func Lookup(key string) (Field, bool) {
	for _, field := range fieldTable {
		if field.Key == key {
			return field, true
		}
	}
	return Field{}, false
}

var fieldTable = []Field{
	{Key: "backend", Env: "SOMEWHERE_BACKEND", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "Machine provider for new machines and the default for unqualified names: apple or firecracker. Empty selects the host default (apple on macOS, firecracker on Linux).",
		ptr:         func(c *Config) any { return &c.Backend }},
	{Key: "paths.stack_dir", Env: "SOMEWHERE_STACK_DIR", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Stack root inside a guest as seen through the host mount, and the directory guest Somewhere treats as the stack. ~ expands to the home directory.",
		ptr:         func(c *Config) any { return &c.Paths.StackDir }},
	{Key: "paths.env_file", Env: "SOMEWHERE_ENV_FILE", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Host copy of somewhere/.env holding private environment credentials; also the fallback source for sw secrets sync.",
		ptr:         func(c *Config) any { return &c.Paths.EnvFile }},
	{Key: "editor", Env: "SOMEWHERE_EDITOR", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Editor command sw open launches: code, zed, cursor or a JetBrains launcher.",
		ptr:         func(c *Config) any { return &c.Editor }},
	{Key: "open_action", Env: "SOMEWHERE_OPEN_ACTION", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "What sw open does with the selected repository by default: editor or terminal.",
		ptr:         func(c *Config) any { return &c.OpenAction }},
	{Key: "gitlab.ssh_base_url", Env: "SOMEWHERE_GITLAB_SSH_URL", Scope: ScopeGuest, Applies: AppliesReprovision,
		Description: "SSH base URL the guests clone company repositories from.",
		ptr:         func(c *Config) any { return &c.GitLab.SSHBaseURL }},
	{Key: "gitlab.mirror_url", Env: "SOMEWHERE_GIT_MIRROR", Scope: ScopeGuest, Applies: AppliesReprovision,
		Description: "Base URL of the host's read-only Git mirrors that guest provisioning fetches from before GitLab; empty uses git:// on the guest's host alias, off fetches from GitLab only.",
		ptr:         func(c *Config) any { return &c.GitLab.MirrorURL }},
	{Key: "ports.frontend", Env: "SOMEWHERE_FRONTEND_PORT", Scope: ScopeBoth, Applies: AppliesReprovision,
		Description: "Guest port the frontend dev server listens on; the idle probe watches it for connected clients.",
		ptr:         func(c *Config) any { return &c.Ports.Frontend }},
	{Key: "concurrency.repositories", Env: "SOMEWHERE_REPOSITORY_CONCURRENCY", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "How many repositories the pickers and stack commands inspect at once.",
		ptr:         func(c *Config) any { return &c.Concurrency.Repositories }},
	{Key: "database.host", Env: "SOMEWHERE_DB_HOST", Scope: ScopeBoth, Applies: AppliesNextRun,
		Description: "Optional remote PostgreSQL host used when a workload pack configures remote database access.",
		ptr:         func(c *Config) any { return &c.Database.Host }},
	{Key: "database.port", Env: "SOMEWHERE_DB_PORT", Scope: ScopeBoth, Applies: AppliesNextRun,
		Description: "Remote PostgreSQL TCP port.",
		ptr:         func(c *Config) any { return &c.Database.Port }},
	{Key: "database.name", Env: "SOMEWHERE_DB_NAME", Scope: ScopeBoth, Applies: AppliesNextRun,
		Description: "Optional remote PostgreSQL database name.",
		ptr:         func(c *Config) any { return &c.Database.Name }},
	{Key: "database.user", Env: "SOMEWHERE_DB_USER", Scope: ScopeBoth, Applies: AppliesNextRun,
		Description: "Optional remote PostgreSQL user. Its password is SOMEWHERE_DB_PASSWORD in the private env file, never configuration.",
		ptr:         func(c *Config) any { return &c.Database.User }},
	{Key: "database.local_host", Env: "SOMEWHERE_DB_LOCAL_HOST", Scope: ScopeBoth, Applies: AppliesNextRun,
		Description: "Host of the local PostgreSQL inside a guest.",
		ptr:         func(c *Config) any { return &c.Database.LocalHost }},
	{Key: "database.local_port", Env: "SOMEWHERE_DB_LOCAL_PORT", Scope: ScopeBoth, Applies: AppliesNextRun,
		Description: "Port of the local PostgreSQL inside a guest.",
		ptr:         func(c *Config) any { return &c.Database.LocalPort }},
	{Key: "database.local_name", Env: "SOMEWHERE_DB_LOCAL_NAME", Scope: ScopeBoth, Applies: AppliesReprovision,
		Description: "Name of the local development database.",
		ptr:         func(c *Config) any { return &c.Database.LocalName }},
	{Key: "database.local_user", Env: "SOMEWHERE_DB_LOCAL_USER", Scope: ScopeBoth, Applies: AppliesReprovision,
		Description: "Role that owns the local development database.",
		ptr:         func(c *Config) any { return &c.Database.LocalUser }},
	{Key: "database.local_password", Scope: ScopeBoth, Applies: AppliesReprovision, Sensitive: true,
		Description: "Password of the local development database role. It is a well-known development value, but it is still never printed.",
		ptr:         func(c *Config) any { return &c.Database.LocalPassword }},
	{Key: "database.schema", Env: "SOMEWHERE_DB_SCHEMA", Scope: ScopeBoth, Applies: AppliesNextRun,
		Description: "Default schema the local database serves.",
		ptr:         func(c *Config) any { return &c.Database.Schema }},
	{Key: "gateway.mac_ssh_target", Env: "SOMEWHERE_GATEWAY_TARGET", Scope: ScopeHost, Applies: AppliesServiceRestart,
		Description: "SSH destination of the Mac whose VPN a Linux host falls back to when the company network is not reachable directly.",
		ptr:         func(c *Config) any { return &c.Gateway.MacSSHTarget }},
	{Key: "gateway.socks_port", Env: "SOMEWHERE_GATEWAY_SOCKS_PORT", Scope: ScopeHost, Applies: AppliesServiceRestart,
		Description: "Port of the SOCKS proxy the fallback gateway opens on the host gateway address.",
		ptr:         func(c *Config) any { return &c.Gateway.SocksPort }},
	{Key: "aws.profile", Env: "SOMEWHERE_AWS_PROFILE", Scope: ScopeBoth, Applies: AppliesNextRun,
		Description: "Temporary AWS profile to synchronize; empty disables synchronization.", ptr: func(c *Config) any { return &c.AWS.Profile }},
	{Key: "aws.source_profile", Env: "SOMEWHERE_AWS_SOURCE_PROFILE", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Optional long-lived IAM base profile used by sw aws login to mint a temporary MFA session for aws.profile.", ptr: func(c *Config) any { return &c.AWS.SourceProfile }},
	{Key: "aws.region", Env: "SOMEWHERE_AWS_REGION", Scope: ScopeBoth, Applies: AppliesNextRun,
		Description: "AWS region used for the read-only STS credential check.", ptr: func(c *Config) any { return &c.AWS.Region }},
	{Key: "aws.source_ssh", Env: "SOMEWHERE_AWS_SOURCE_SSH", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Authorized SSH source for AWS login and profile reads; empty uses the local host.", ptr: func(c *Config) any { return &c.AWS.SourceSSH }},
	{Key: "aws.credentials_file", Env: "SOMEWHERE_AWS_CREDENTIALS_FILE", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Credentials file on the source host; ~ expands on that host. Only the selected temporary profile is read.", ptr: func(c *Config) any { return &c.AWS.CredentialsFile }},
	{Key: "aws.login_command", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Optional custom authentication executable and arguments on the source host; empty discovers the official AWS CLI (aws) and offers to install it if missing.", ptr: func(c *Config) any { return &c.AWS.LoginCommand }},
	{Key: "aws.sync_on_provision", Env: "SOMEWHERE_AWS_SYNC_ON_PROVISION", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Synchronize the configured AWS profile during ticket provisioning; never during seed/base provisioning.", ptr: func(c *Config) any { return &c.AWS.SyncOnProvision }},
	{Key: "vpn.mode", Env: "SOMEWHERE_VPN_MODE", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "How Somewhere uses a work VPN: none (direct networking), external (host-managed corporate VPN checked via probe_targets) or managed (Somewhere-managed gateway).", ptr: func(c *Config) any { return &c.VPN.Mode }},
	{Key: "vpn.placement", Env: "SOMEWHERE_VPN_PLACEMENT", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Where the work VPN gateway runs: remote (a cloud machine), local (a machine on this computer) or native (a process on this computer).", ptr: func(c *Config) any { return &c.VPN.Placement }},
	{Key: "vpn.remote_target", Env: "SOMEWHERE_VPN_REMOTE_TARGET", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "Tailscale DNS name of the remote work VPN gateway; empty falls back to the legacy cloud record.", ptr: func(c *Config) any { return &c.VPN.RemoteTarget }},
	{Key: "vpn.synthetic_prefix", Env: "SOMEWHERE_VPN_SYNTHETIC_PREFIX", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Canonical IPv4 CIDR (/16 to /24 inside 198.18.0.0/15) used for per-hostname synthetic addresses; empty keeps the placement default.", ptr: func(c *Config) any { return &c.VPN.SyntheticPrefix }},
	{Key: "vpn.guards", Env: "SOMEWHERE_VPN_GUARDS", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Scope of host /etc/resolver fail-closed guards: strict-only (guard strict rules only), all (guard strict and prefer-vpn rules) or off.", ptr: func(c *Config) any { return &c.VPN.Guards }},
	{Key: "vpn.rules_file", Env: "SOMEWHERE_VPN_RULES_FILE", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Path to the YAML hostname rules file; empty uses config/work-vpn/rules.yaml when present.", ptr: func(c *Config) any { return &c.VPN.RulesFile }},
	{Key: "vpn.pool.eviction", Env: "SOMEWHERE_VPN_POOL_EVICTION", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Synthetic address pool eviction policy: lru (reclaim oldest idle entries) or none.", ptr: func(c *Config) any { return &c.VPN.Pool.Eviction }},
	{Key: "vpn.pool.warn_percent", Env: "SOMEWHERE_VPN_POOL_WARN_PERCENT", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Synthetic address pool utilisation percentage (1 to 100) at which health warns.", ptr: func(c *Config) any { return &c.VPN.Pool.WarnPercent }},
	{Key: "vpn.probe_targets", Env: "SOMEWHERE_VPN_PROBE_TARGETS", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "Host:port endpoints probed to verify corporate network reachability in external and managed modes.", ptr: func(c *Config) any { return &c.VPN.ProbeTargets }},
	{Key: "vpn.tailnet_share", Env: "SOMEWHERE_VPN_TAILNET_SHARE", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Share the native gateway over Tailscale via tsnet (true by default; false runs local-only loopback mode without Tailscale).", ptr: func(c *Config) any { return &c.VPN.TailnetShare }},
	{Key: "vpn.local_dns_addr", Env: "SOMEWHERE_VPN_LOCAL_DNS_ADDR", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Loopback UDP/TCP DNS listen address used by the native gateway when vpn.tailnet_share is false (default 127.0.0.1:5353).", ptr: func(c *Config) any { return &c.VPN.LocalDNSAddr }},
	{Key: "accounts.store", Env: "SOMEWHERE_ACCOUNTS_STORE", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Where account credentials such as GitLab and Jenkins tokens are kept: keychain (the login Keychain) or 1password (the op CLI).", ptr: func(c *Config) any { return &c.Accounts.Store }},
	{Key: "accounts.op_vault", Env: "SOMEWHERE_ACCOUNTS_OP_VAULT", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "The 1Password vault that holds Somewhere's account items, when accounts.store is 1password.", ptr: func(c *Config) any { return &c.Accounts.OPVault }},
	{Key: "network.proget_probe_url", Env: "SOMEWHERE_PROGET_PROBE_URL", Scope: ScopeBoth, Applies: AppliesReprovision,
		Description: "ProGet URL whose reachability decides between the direct route and the gateway; its host is also written to guest /etc/hosts.",
		ptr:         func(c *Config) any { return &c.Network.ProGetProbeURL }},
	{Key: "network.gitlab_ssh_host", Env: "SOMEWHERE_GITLAB_SSH_HOST", Scope: ScopeBoth, Applies: AppliesReprovision,
		Description: "GitLab SSH host probed for reachability and pinned in guest known_hosts.",
		ptr:         func(c *Config) any { return &c.Network.GitLabSSHHost }},
	{Key: "network.gitlab_ssh_port", Env: "SOMEWHERE_GITLAB_SSH_PORT", Scope: ScopeBoth, Applies: AppliesReprovision,
		Description: "GitLab SSH port.",
		ptr:         func(c *Config) any { return &c.Network.GitLabSSHPort }},
	{Key: "network.ca_bundle_path", Env: "SOMEWHERE_CA_BUNDLE_PATH", Scope: ScopeBoth, Applies: AppliesReprovision,
		Description: "Optional PEM file of corporate root CA certificates to propagate into Linux guests.",
		ptr:         func(c *Config) any { return &c.Network.CABundlePath }},
	{Key: "network.propagate_proxy", Env: "SOMEWHERE_PROPAGATE_PROXY", Scope: ScopeBoth, Applies: AppliesReprovision,
		Description: "Propagate host HTTP_PROXY, HTTPS_PROXY, and NO_PROXY settings into Linux guests.",
		ptr:         func(c *Config) any { return &c.Network.PropagateProxy }},
	{Key: "machines.idle_timeout", Env: "SOMEWHERE_MACHINE_IDLE_TIMEOUT", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "How long a running ticket machine may go unused before the daemon's idle sweep (machine.idle-sweep.v1) stops it, as a duration such as 30m; 0 disables the policy.",
		ptr:         func(c *Config) any { return &c.Machines.IdleTimeout }},
	{Key: "machines.mirror_refresh", Env: "SOMEWHERE_MACHINE_MIRROR_REFRESH", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "How often swd refreshes the host's Git mirrors of the manifest's repositories (gitlab.mirror.refresh.v1), as a duration of at least 1m such as 15m; 0 turns the schedule off.",
		ptr:         func(c *Config) any { return &c.Machines.MirrorRefresh }},
	{Key: "machines.memory_mib", Env: "SOMEWHERE_MACHINE_MEMORY_MIB", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Memory cap in MiB applied to each ticket machine when it is created or cloned on Apple container; 0 leaves machines uncapped. Base is never capped.",
		ptr:         func(c *Config) any { return &c.Machines.MemoryMiB }},

	{Key: "firecracker.imported_machine_ids", Env: "SOMEWHERE_FIRECRACKER_IMPORTED_MACHINE_IDS", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Explicit runtime machine IDs imported from existing development VMs; excludes other bootstrap guests.", ptr: func(c *Config) any { return &c.Firecracker.ImportedMachineIDs }},
	{Key: "firecracker.imported_base_generations", Env: "SOMEWHERE_FIRECRACKER_IMPORTED_BASE_GENERATIONS", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Explicit clean seed disk generations admitted for application cloning; the first is the base when no public application base is published. Other generic clones remain unmanaged.", ptr: func(c *Config) any { return &c.Firecracker.ImportedBaseGenerations }},
	{Key: "firecracker.socket", Env: "SOMEWHERE_FIRECRACKER_SOCKET", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "Local Somewhere runtime administration socket for Firecracker machines.", ptr: func(c *Config) any { return &c.Firecracker.Socket }},
	{Key: "firecracker.cpus", Env: "SOMEWHERE_FIRECRACKER_CPUS", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "CPU limit for newly cloned Firecracker application machines.", ptr: func(c *Config) any { return &c.Firecracker.CPUs }},
	{Key: "firecracker.memory_mib", Env: "SOMEWHERE_FIRECRACKER_MEMORY_MIB", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Concrete memory limit in MiB for newly cloned Firecracker application machines.", ptr: func(c *Config) any { return &c.Firecracker.MemoryMiB }},
	{Key: "firecracker.host_address", Env: "SOMEWHERE_FIRECRACKER_HOST_ADDRESS", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Host gateway address from the checked Firecracker network topology; required for application provisioning.", ptr: func(c *Config) any { return &c.Firecracker.HostAddress }},
	{Key: "firecracker.base.freshness_expiry", Env: "SOMEWHERE_BASE_FRESHNESS_EXPIRY", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Maximum age of a cached base remote observation, as a positive Go duration.", ptr: func(c *Config) any { return &c.Firecracker.Base.FreshnessExpiry }},
	{Key: "firecracker.base.image_sha256", Env: "SOMEWHERE_FIRECRACKER_BASE_IMAGE_SHA256", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Explicit imported canonical bootstrap image manifest SHA-256 for new application bases.", ptr: func(c *Config) any { return &c.Firecracker.Base.ImageSHA256 }},
	{Key: "firecracker.base.kernel_sha256", Env: "SOMEWHERE_FIRECRACKER_BASE_KERNEL_SHA256", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Explicit imported Linux kernel manifest SHA-256 for new application bases.", ptr: func(c *Config) any { return &c.Firecracker.Base.KernelSHA256 }},
	{Key: "firecracker.base.vmm_sha256", Env: "SOMEWHERE_FIRECRACKER_BASE_VMM_SHA256", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Explicit approved Firecracker VMM manifest SHA-256 for new application bases.", ptr: func(c *Config) any { return &c.Firecracker.Base.VMMSHA256 }},
	{Key: "firecracker.base.root_gib", Env: "SOMEWHERE_FIRECRACKER_BASE_ROOT_GIB", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Root capacity in GiB for new application builders and their verification clones.", ptr: func(c *Config) any { return &c.Firecracker.Base.RootGiB }},
	{Key: "firecracker.base.database_gib", Env: "SOMEWHERE_FIRECRACKER_BASE_DATABASE_GIB", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Independent PostgreSQL volume capacity in GiB for application bases.", ptr: func(c *Config) any { return &c.Firecracker.Base.DatabaseGiB }},
	{Key: "firecracker.base.containers_gib", Env: "SOMEWHERE_FIRECRACKER_BASE_CONTAINERS_GIB", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Independent container volume capacity in GiB for application bases.", ptr: func(c *Config) any { return &c.Firecracker.Base.ContainersGiB }},
	{Key: "firecracker.base.companion", Env: "SOMEWHERE_FIRECRACKER_BASE_COMPANION", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Checked Linux companion for new application base work; empty uses this host executable.", ptr: func(c *Config) any { return &c.Firecracker.Base.Companion }},
	{Key: "firecracker.base.provision_archive", Env: "SOMEWHERE_FIRECRACKER_BASE_PROVISION_ARCHIVE", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Absolute path to an external application provisioning archive approved by the host administrator.", ptr: func(c *Config) any { return &c.Firecracker.Base.ProvisionArchive }},
	{Key: "firecracker.base.credential_file", Env: "SOMEWHERE_FIRECRACKER_BASE_CREDENTIAL_FILE", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "Absolute path to a private database credential file used only for external application base refresh.", ptr: func(c *Config) any { return &c.Firecracker.Base.CredentialFile }},
	{Key: "apple.image", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "OCI image Apple container machines boot from, with a version tag or digest, never latest.",
		ptr:         func(c *Config) any { return &c.Apple.Image }},
	{Key: "apple.cpus", Scope: ScopeHost, Applies: AppliesNextRun,
		Description: "CPU count for new Apple container machines.",
		ptr:         func(c *Config) any { return &c.Apple.CPUs }},
	{Key: "fleet.local_name", Env: "SOMEWHERE_FLEET_LOCAL_NAME", Scope: ScopeHost, Applies: AppliesServiceRestart,
		Description: "Label of this host in sw fleet and dashboard output; empty means the short hostname.",
		ptr:         func(c *Config) any { return &c.Fleet.LocalName }},
	{Key: "fleet.port", Env: "SOMEWHERE_FLEET_PORT", Scope: ScopeHost, Applies: AppliesServiceRestart,
		Description: "Port swd --tailnet serves its peer routes on, on the host node's tailnet addresses, over HTTPS with the node's certificate.",
		ptr:         func(c *Config) any { return &c.Fleet.Port }},
	{Key: "dashboard.listen", Env: "SOMEWHERE_DASHBOARD_LISTEN", Scope: ScopeHost, Applies: AppliesServiceRestart,
		Description: "host:port sw dashboard binds; keep it on loopback and publish it with tailscale serve.",
		ptr:         func(c *Config) any { return &c.Dashboard.Listen }},
	{Key: "dashboard.refresh", Env: "SOMEWHERE_DASHBOARD_REFRESH", Scope: ScopeHost, Applies: AppliesServiceRestart,
		Description: "Browser poll and snapshot cache interval for the dashboard, as a duration such as 10s.",
		ptr:         func(c *Config) any { return &c.Dashboard.Refresh }},
	{Key: "dashboard.open", Scope: ScopeHost, Applies: AppliesServiceRestart,
		Description: "Open the default browser when the dashboard starts and a display is available.",
		ptr:         func(c *Config) any { return &c.Dashboard.Open }},
	{Key: "dashboard.tailnet", Scope: ScopeHost, Applies: AppliesServiceRestart,
		Description: "Also listen on the Tailscale network with tsnet.",
		ptr:         func(c *Config) any { return &c.Dashboard.Tailnet }},
	{Key: "dashboard.tailnet_hostname", Env: "SOMEWHERE_DASHBOARD_TAILNET_HOSTNAME", Scope: ScopeHost, Applies: AppliesServiceRestart,
		Description: "Tailnet host name the dashboard registers when dashboard.tailnet is on.",
		ptr:         func(c *Config) any { return &c.Dashboard.TailnetHostname }},
	{Key: "toolchain.java_services", Env: "SOMEWHERE_JAVA_SERVICES", Scope: ScopeGuest, Applies: AppliesReprovision,
		Description: "SDKMAN Java identifier the default Java services build and run with.",
		ptr:         func(c *Config) any { return &c.Toolchain.JavaServices }},
	{Key: "toolchain.java_services_extra", Env: "SOMEWHERE_JAVA_SERVICES_EXTRA", Scope: ScopeGuest, Applies: AppliesReprovision,
		Description: "Additional SDKMAN JDKs installed in guests for selected service runtimes (Java 11, 17 and 25).",
		ptr:         func(c *Config) any { return &c.Toolchain.JavaServicesExtra }},
	{Key: "toolchain.maven", Env: "SOMEWHERE_MAVEN_VERSION", Scope: ScopeGuest, Applies: AppliesReprovision,
		Description: "Maven version installed in guests.",
		ptr:         func(c *Config) any { return &c.Toolchain.Maven }},
	{Key: "toolchain.node_default", Env: "SOMEWHERE_NODE_DEFAULT", Scope: ScopeGuest, Applies: AppliesReprovision,
		Description: "Node.js major version guests use by default.",
		ptr:         func(c *Config) any { return &c.Toolchain.NodeDefault }},
	{Key: "toolchain.node_extra", Env: "SOMEWHERE_NODE_EXTRA", Scope: ScopeGuest, Applies: AppliesReprovision,
		Description: "Additional Node.js versions installed in guests for repositories that pin older releases.",
		ptr:         func(c *Config) any { return &c.Toolchain.NodeExtra }},
	{Key: "toolchain.pnpm", Env: "SOMEWHERE_PNPM_VERSION", Scope: ScopeGuest, Applies: AppliesReprovision,
		Description: "pnpm version installed in guests.",
		ptr:         func(c *Config) any { return &c.Toolchain.PNPM }},
	{Key: "toolchain.yarn", Env: "SOMEWHERE_YARN_VERSION", Scope: ScopeGuest, Applies: AppliesReprovision,
		Description: "Yarn version enabled through corepack in guests.",
		ptr:         func(c *Config) any { return &c.Toolchain.Yarn }},
	{Key: "toolchain.corepack", Env: "SOMEWHERE_COREPACK_VERSION", Scope: ScopeGuest, Applies: AppliesReprovision,
		Description: "Pinned Corepack version that supplies the guest package-manager shims.",
		ptr:         func(c *Config) any { return &c.Toolchain.Corepack }},
	{Key: "toolchain.agent_browser", Env: "SOMEWHERE_AGENT_BROWSER_VERSION", Scope: ScopeGuest, Applies: AppliesReprovision,
		Description: "agent-browser version installed in guests.",
		ptr:         func(c *Config) any { return &c.Toolchain.AgentBrowser }},
	{Key: "toolchain.chrome_devtools_mcp", Env: "SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION", Scope: ScopeBoth,
		Applies:     "next machine provisioning, sw machine sync-agent-tools or sw host sync-agent-tools",
		Description: "Pinned Chrome DevTools MCP version shared by host and guest agent clients.",
		ptr:         func(c *Config) any { return &c.Toolchain.ChromeDevToolsMCP }},
	{Key: "toolchain.build_headroom_mib", Env: "SOMEWHERE_BUILD_HEADROOM_MIB", Scope: ScopeGuest, Applies: AppliesReprovision,
		Description: "Memory a guest keeps out of the build ceiling for the OS, PostgreSQL and caches, in MiB. 0 picks 1 GiB on machines up to 6 GiB and 2 GiB above that.",
		ptr:         func(c *Config) any { return &c.Toolchain.BuildHeadroomMiB }},
	{Key: "toolchain.build_timeout", Env: "SOMEWHERE_BUILD_TIMEOUT", Scope: ScopeGuest, Applies: AppliesReprovision,
		Description: "Longest one build inside a guest may run, downloads included, as a duration such as 30m.",
		ptr:         func(c *Config) any { return &c.Toolchain.BuildTimeout }},
	{Key: "extensions.untrusted.memory_mib", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "The most memory in MiB an untrusted provider or capability bundle may ask for, 16 to 4096; swd refuses to load a bundle that asks for more. 0 is the default, 512.",
		ptr:         func(c *Config) any { return &c.Extensions.Untrusted.MemoryMiB }},
	{Key: "extensions.untrusted.cpu_percent", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "The most CPU, in per cent of one CPU, an untrusted bundle may ask for, 10 to 400. 0 is the default, 100.",
		ptr:         func(c *Config) any { return &c.Extensions.Untrusted.CPUPercent }},
	{Key: "extensions.untrusted.tasks", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "The most processes and threads an untrusted bundle may ask for, 4 to 256. 0 is the default, 64.",
		ptr:         func(c *Config) any { return &c.Extensions.Untrusted.Tasks }},
	{Key: "updates.channel", Env: "SOMEWHERE_UPDATES_CHANNEL", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "Release channel the host updater follows: stable (the default), beta, canary or local. sw update --channel overrides it for one run.",
		ptr:         func(c *Config) any { return &c.Updates.Channel }},
	{Key: "updates.manifest_url", Env: "SOMEWHERE_UPDATES_MANIFEST_URL", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "https:// or file:/// URL of the release mirror or manifest the updater and swd read; empty uses the channel's GitHub release.",
		ptr:         func(c *Config) any { return &c.Updates.ManifestURL }},
	{Key: "updates.check_interval", Env: "SOMEWHERE_UPDATES_CHECK_INTERVAL", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "How often swd checks for an update, as a duration such as 15m (the default, at least a minute); 0 turns the check off.",
		ptr:         func(c *Config) any { return &c.Updates.CheckInterval }},
	{Key: "updates.idle_auto_apply", Env: "SOMEWHERE_UPDATES_IDLE_AUTO_APPLY", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "Let the host updater apply a staged release once the daemon is idle, with no interactive session or live VPN sign-in; off by default.",
		ptr:         func(c *Config) any { return &c.Updates.IdleAutoApply }},
	{Key: "updates.experimental_convergence", Env: "SOMEWHERE_UPDATES_EXPERIMENTAL_CONVERGENCE", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "Enable the fleet convergence verbs (host.upgrade.v1, fleet.converge.v1, release.quarantine.v1) on this host; off by default.",
		ptr:         func(c *Config) any { return &c.Updates.ExperimentalConvergence }},
	{Key: "updates.live_convergence", Env: "SOMEWHERE_UPDATES_LIVE_CONVERGENCE", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "Use the live five-wave fleet convergence executor instead of dry-run when updates.experimental_convergence is also true; off by default.",
		ptr:         func(c *Config) any { return &c.Updates.LiveConvergence }},
	{Key: "updates.allow_dev_signers", Scope: ScopeHost, Applies: AppliesNextRunAndDaemon,
		Description: "OpenSSH SHA-256 key fingerprints (SHA256:...) allowed to verify sw-dev-release signatures on local-channel manifests; empty rejects all dev signers.",
		ptr:         func(c *Config) any { return &c.Updates.AllowDevSigners }},
}
