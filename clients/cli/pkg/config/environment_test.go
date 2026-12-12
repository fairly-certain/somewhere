package config

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// environmentCase is one variable, a valid value for it, and where it must land.
type environmentCase struct {
	name, value string
	got         func(Config) string
}

func environmentCases() []environmentCase {
	s := func(name, value string, field func(Config) string) environmentCase {
		return environmentCase{name, value, field}
	}
	n := func(name, value string, field func(Config) int) environmentCase {
		return environmentCase{name, value, func(cfg Config) string { return fmt.Sprint(field(cfg)) }}
	}
	return []environmentCase{
		s("SOMEWHERE_BASE_FRESHNESS_EXPIRY", "2h", func(c Config) string { return c.Firecracker.Base.FreshnessExpiry }),
		s("SOMEWHERE_FIRECRACKER_IMPORTED_MACHINE_IDS", strings.Repeat("a", 32), func(c Config) string { return strings.Join(c.Firecracker.ImportedMachineIDs, ",") }),
		s("SOMEWHERE_FIRECRACKER_IMPORTED_BASE_GENERATIONS", strings.Repeat("b", 32), func(c Config) string { return strings.Join(c.Firecracker.ImportedBaseGenerations, ",") }),
		s("SOMEWHERE_FIRECRACKER_SOCKET", "/tmp/forge-test.sock", func(c Config) string { return c.Firecracker.Socket }),
		s("SOMEWHERE_FIRECRACKER_HOST_ADDRESS", "172.31.240.1", func(c Config) string { return c.Firecracker.HostAddress }),
		n("SOMEWHERE_FIRECRACKER_CPUS", "6", func(c Config) int { return c.Firecracker.CPUs }),
		n("SOMEWHERE_FIRECRACKER_MEMORY_MIB", "6144", func(c Config) int { return c.Firecracker.MemoryMiB }),
		s("SOMEWHERE_FIRECRACKER_BASE_IMAGE_SHA256", strings.Repeat("a", 64), func(c Config) string { return c.Firecracker.Base.ImageSHA256 }),
		s("SOMEWHERE_FIRECRACKER_BASE_KERNEL_SHA256", strings.Repeat("b", 64), func(c Config) string { return c.Firecracker.Base.KernelSHA256 }),
		s("SOMEWHERE_FIRECRACKER_BASE_VMM_SHA256", strings.Repeat("c", 64), func(c Config) string { return c.Firecracker.Base.VMMSHA256 }),
		n("SOMEWHERE_FIRECRACKER_BASE_ROOT_GIB", "96", func(c Config) int { return c.Firecracker.Base.RootGiB }),
		n("SOMEWHERE_FIRECRACKER_BASE_DATABASE_GIB", "24", func(c Config) int { return c.Firecracker.Base.DatabaseGiB }),
		n("SOMEWHERE_FIRECRACKER_BASE_CONTAINERS_GIB", "32", func(c Config) int { return c.Firecracker.Base.ContainersGiB }),
		s("SOMEWHERE_FIRECRACKER_BASE_COMPANION", "/tmp/checked-forge", func(c Config) string { return c.Firecracker.Base.Companion }),
		s("SOMEWHERE_FIRECRACKER_BASE_PROVISION_ARCHIVE", "/tmp/provision.tar", func(c Config) string { return c.Firecracker.Base.ProvisionArchive }),
		s("SOMEWHERE_FIRECRACKER_BASE_CREDENTIAL_FILE", "/tmp/base-credentials.env", func(c Config) string { return c.Firecracker.Base.CredentialFile }),
		s("SOMEWHERE_AWS_PROFILE", "qa-test", func(c Config) string { return c.AWS.Profile }),
		s("SOMEWHERE_AWS_SOURCE_PROFILE", "qa-base", func(c Config) string { return c.AWS.SourceProfile }),
		s("SOMEWHERE_AWS_REGION", "eu-west-2", func(c Config) string { return c.AWS.Region }),
		s("SOMEWHERE_UPDATES_CHANNEL", "beta", func(c Config) string { return c.Updates.Channel }),
		s("SOMEWHERE_UPDATES_MANIFEST_URL", "https://mirror.example.test/forge", func(c Config) string { return c.Updates.ManifestURL }),
		s("SOMEWHERE_UPDATES_CHECK_INTERVAL", "30m", func(c Config) string { return c.Updates.CheckInterval }),
		s("SOMEWHERE_UPDATES_IDLE_AUTO_APPLY", "true", func(c Config) string { return fmt.Sprint(c.Updates.IdleAutoApply) }),
		s("SOMEWHERE_UPDATES_EXPERIMENTAL_CONVERGENCE", "true", func(c Config) string { return fmt.Sprint(c.Updates.ExperimentalConvergence) }),
		s("SOMEWHERE_UPDATES_LIVE_CONVERGENCE", "true", func(c Config) string { return fmt.Sprint(c.Updates.LiveConvergence) }),
		s("SOMEWHERE_VPN_MODE", "external", func(c Config) string { return c.VPN.Mode }),
		s("SOMEWHERE_VPN_PLACEMENT", "native", func(c Config) string { return c.VPN.Placement }),
		s("SOMEWHERE_VPN_REMOTE_TARGET", "gw.example.ts.net", func(c Config) string { return c.VPN.RemoteTarget }),
		s("SOMEWHERE_VPN_SYNTHETIC_PREFIX", "198.19.0.0/16", func(c Config) string { return c.VPN.SyntheticPrefix }),
		s("SOMEWHERE_VPN_GUARDS", "all", func(c Config) string { return c.VPN.Guards }),
		s("SOMEWHERE_VPN_RULES_FILE", "/tmp/vpn-rules.yaml", func(c Config) string { return c.VPN.RulesFile }),
		s("SOMEWHERE_VPN_POOL_EVICTION", "lru", func(c Config) string { return c.VPN.Pool.Eviction }),
		n("SOMEWHERE_VPN_POOL_WARN_PERCENT", "75", func(c Config) int { return c.VPN.Pool.WarnPercent }),
		s("SOMEWHERE_VPN_PROBE_TARGETS", "db.internal:5432, git.internal:443", func(c Config) string { return strings.Join(c.VPN.ProbeTargets, "|") }),
		s("SOMEWHERE_ACCOUNTS_STORE", "1password", func(c Config) string { return c.Accounts.Store }),
		s("SOMEWHERE_ACCOUNTS_OP_VAULT", "Work", func(c Config) string { return c.Accounts.OPVault }),
		s("SOMEWHERE_AWS_SOURCE_SSH", "auth-host", func(c Config) string { return c.AWS.SourceSSH }),
		s("SOMEWHERE_AWS_CREDENTIALS_FILE", "/tmp/qa-credentials", func(c Config) string { return c.AWS.CredentialsFile }),
		s("SOMEWHERE_AWS_SYNC_ON_PROVISION", "false", func(c Config) string { return fmt.Sprint(c.AWS.SyncOnProvision) }),
		s("SOMEWHERE_BACKEND", "firecracker", func(c Config) string { return c.Backend }),
		s("SOMEWHERE_EDITOR", "zed", func(c Config) string { return c.Editor }),
		s("SOMEWHERE_OPEN_ACTION", "terminal", func(c Config) string { return c.OpenAction }),
		s("SOMEWHERE_STACK_DIR", "/srv/stack", func(c Config) string { return c.Paths.StackDir }),
		s("SOMEWHERE_ENV_FILE", "/etc/forge.env", func(c Config) string { return c.Paths.EnvFile }),
		s("SOMEWHERE_GITLAB_SSH_URL", "ssh://git@gitlab.example.test", func(c Config) string { return c.GitLab.SSHBaseURL }),
		s("SOMEWHERE_JAVA_SERVICES", "21.0.1-tem", func(c Config) string { return c.Toolchain.JavaServices }),
		s("SOMEWHERE_MAVEN_VERSION", "3.9.1", func(c Config) string { return c.Toolchain.Maven }),
		s("SOMEWHERE_NODE_DEFAULT", "26", func(c Config) string { return c.Toolchain.NodeDefault }),
		s("SOMEWHERE_PNPM_VERSION", "11.1.0", func(c Config) string { return c.Toolchain.PNPM }),
		s("SOMEWHERE_YARN_VERSION", "1.22.1", func(c Config) string { return c.Toolchain.Yarn }),
		s("SOMEWHERE_COREPACK_VERSION", "0.35.0", func(c Config) string { return c.Toolchain.Corepack }),
		s("SOMEWHERE_AGENT_BROWSER_VERSION", "1.2.3", func(c Config) string { return c.Toolchain.AgentBrowser }),
		s("SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION", "1.2.3", func(c Config) string { return c.Toolchain.ChromeDevToolsMCP }),
		s("SOMEWHERE_BUILD_TIMEOUT", "45m", func(c Config) string { return c.Toolchain.BuildTimeout }),
		n("SOMEWHERE_BUILD_HEADROOM_MIB", "1536", func(c Config) int { return c.Toolchain.BuildHeadroomMiB }),
		s("SOMEWHERE_DB_HOST", "db.example.test", func(c Config) string { return c.Database.Host }),
		s("SOMEWHERE_DB_NAME", "app_db", func(c Config) string { return c.Database.Name }),
		s("SOMEWHERE_DB_USER", "app_user", func(c Config) string { return c.Database.User }),
		s("SOMEWHERE_DB_LOCAL_HOST", "127.0.0.2", func(c Config) string { return c.Database.LocalHost }),
		s("SOMEWHERE_DB_LOCAL_NAME", "local_name", func(c Config) string { return c.Database.LocalName }),
		s("SOMEWHERE_DB_LOCAL_USER", "local_user", func(c Config) string { return c.Database.LocalUser }),
		s("SOMEWHERE_DB_SCHEMA", "app_schema", func(c Config) string { return c.Database.Schema }),
		s("SOMEWHERE_GIT_MIRROR", "git://host.forge.internal", func(c Config) string { return c.GitLab.MirrorURL }),
		s("SOMEWHERE_GATEWAY_TARGET", "mac-alias", func(c Config) string { return c.Gateway.MacSSHTarget }),
		s("SOMEWHERE_PROGET_PROBE_URL", "https://proget.example.test/probe.pom", func(c Config) string { return c.Network.ProGetProbeURL }),
		s("SOMEWHERE_GITLAB_SSH_HOST", "ssh.gitlab.example.test", func(c Config) string { return c.Network.GitLabSSHHost }),
		s("SOMEWHERE_CA_BUNDLE_PATH", "/tmp/corp-ca.pem", func(c Config) string { return c.Network.CABundlePath }),
		s("SOMEWHERE_PROPAGATE_PROXY", "true", func(c Config) string { return fmt.Sprint(c.Network.PropagateProxy) }),
		s("SOMEWHERE_VPN_TAILNET_SHARE", "false", func(c Config) string { return fmt.Sprint(c.VPN.TailnetShare) }),
		s("SOMEWHERE_VPN_LOCAL_DNS_ADDR", "127.0.0.1:1053", func(c Config) string { return c.VPN.LocalDNSAddr }),
		s("SOMEWHERE_MACHINE_IDLE_TIMEOUT", "45m", func(c Config) string { return c.Machines.IdleTimeout }),
		s("SOMEWHERE_MACHINE_MIRROR_REFRESH", "30m", func(c Config) string { return c.Machines.MirrorRefresh }),
		s("SOMEWHERE_FLEET_LOCAL_NAME", "workstation", func(c Config) string { return c.Fleet.LocalName }),
		s("SOMEWHERE_DASHBOARD_LISTEN", "127.0.0.1:7999", func(c Config) string { return c.Dashboard.Listen }),
		s("SOMEWHERE_DASHBOARD_REFRESH", "15s", func(c Config) string { return c.Dashboard.Refresh }),
		s("SOMEWHERE_DASHBOARD_TAILNET_HOSTNAME", "forge-lab", func(c Config) string { return c.Dashboard.TailnetHostname }),
		n("SOMEWHERE_FRONTEND_PORT", "3001", func(c Config) int { return c.Ports.Frontend }),
		n("SOMEWHERE_REPOSITORY_CONCURRENCY", "12", func(c Config) int { return c.Concurrency.Repositories }),
		n("SOMEWHERE_DB_PORT", "5433", func(c Config) int { return c.Database.Port }),
		n("SOMEWHERE_DB_LOCAL_PORT", "5434", func(c Config) int { return c.Database.LocalPort }),
		n("SOMEWHERE_GATEWAY_SOCKS_PORT", "1081", func(c Config) int { return c.Gateway.SocksPort }),
		n("SOMEWHERE_GITLAB_SSH_PORT", "2223", func(c Config) int { return c.Network.GitLabSSHPort }),
		n("SOMEWHERE_MACHINE_MEMORY_MIB", "2048", func(c Config) int { return c.Machines.MemoryMiB }),
		n("SOMEWHERE_FLEET_PORT", "9443", func(c Config) int { return c.Fleet.Port }),
		s("SOMEWHERE_NODE_EXTRA", "18, 20 22", func(c Config) string { return strings.Join(c.Toolchain.NodeExtra, "|") }),
		s("SOMEWHERE_JAVA_SERVICES_EXTRA", "25.0.1.0+8-amzn, 24.0.2-amzn", func(c Config) string { return strings.Join(c.Toolchain.JavaServicesExtra, "|") }),
	}
}

func loadWithEnvironment(t *testing.T, env map[string]string) (Config, error) {
	t.Helper()
	home := t.TempDir()
	return Load(Options{HomeDir: home, Username: "tester", GlobalPath: filepath.Join(home, "missing.yaml"),
		LookupEnv: func(name string) (string, bool) { value, ok := env[name]; return value, ok }})
}

// TestEveryEnvironmentVariableLandsInItsField sets each variable alone and
// checks the one field it must change, so no override can be dropped.
func TestEveryEnvironmentVariableLandsInItsField(t *testing.T) {
	split := map[string]string{
		"SOMEWHERE_NODE_EXTRA":          "18|20|22",
		"SOMEWHERE_JAVA_SERVICES_EXTRA": "25.0.1.0+8-amzn|24.0.2-amzn",
		"SOMEWHERE_VPN_PROBE_TARGETS":   "db.internal:5432|git.internal:443",
	}
	for _, test := range environmentCases() {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := loadWithEnvironment(t, map[string]string{test.name: test.value})
			if err != nil {
				t.Fatal(err)
			}
			want := test.value
			if joined, ok := split[test.name]; ok {
				want = joined
			}
			if got := test.got(cfg); got != want {
				t.Fatalf("%s=%q loaded %q", test.name, test.value, got)
			}
		})
	}
}

// TestInvalidEnvironmentIsReportedInADeterministicOrder: with two invalid
// integers set, the same one is named on every load, the first in the list.
func TestInvalidEnvironmentIsReportedInADeterministicOrder(t *testing.T) {
	env := map[string]string{"SOMEWHERE_FRONTEND_PORT": "bad", "SOMEWHERE_REPOSITORY_CONCURRENCY": "bad"}
	for range 50 {
		_, err := loadWithEnvironment(t, env)
		if err == nil || !strings.Contains(err.Error(), "SOMEWHERE_FRONTEND_PORT must be an integer") {
			t.Fatalf("error = %v, want SOMEWHERE_FRONTEND_PORT named first", err)
		}
	}
}

// TestEveryEnvironmentVariableHasACase keeps environmentCases complete: a new
// override must come with the field it is expected to set.
func TestEveryEnvironmentVariableHasACase(t *testing.T) {
	tested := map[string]bool{}
	for _, test := range environmentCases() {
		tested[test.name] = true
	}
	read := environmentNames()
	for _, name := range read {
		if !tested[name] {
			t.Errorf("%s is read but has no case in environmentCases", name)
		}
	}
	if len(read) != len(tested) {
		t.Fatalf("applyEnvironment reads %d variables; environmentCases covers %d", len(read), len(tested))
	}
}
