package config

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// sha256DigestPattern is the hex part of an image digest reference.
var runtimeMachineIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

var sha256DigestPattern = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func pinnedAppleImage(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, " \t\n") {
		return false
	}
	if _, digest, ok := strings.Cut(value, "@sha256:"); ok {
		return sha256DigestPattern.MatchString(digest)
	}
	lastSlash := strings.LastIndexByte(value, '/')
	lastColon := strings.LastIndexByte(value, ':')
	return lastColon > lastSlash && lastColon < len(value)-1 && value[lastColon+1:] != "latest"
}

// Validate rejects incomplete or dangerous defaults before commands run.
func (cfg Config) Validate() error {
	if _, err := cfg.Firecracker.Base.FreshnessDuration(); err != nil {
		return err
	}
	for _, id := range cfg.Firecracker.ImportedMachineIDs {
		if !runtimeMachineIDPattern.MatchString(id) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", "firecracker.imported_machine_ids requires lowercase 32-character runtime IDs")
		}
	}
	for _, id := range cfg.Firecracker.ImportedBaseGenerations {
		if !runtimeMachineIDPattern.MatchString(id) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", "firecracker.imported_base_generations requires lowercase 32-character runtime IDs")
		}
	}
	checks := []struct {
		ok      bool
		message string
	}{
		{cfg.Backend == "" || cfg.Backend == "firecracker" || cfg.Backend == "apple", "backend must be empty, firecracker, or apple"},
		{pinnedAppleImage(cfg.Apple.Image), "apple.image must be an OCI image with a version tag or sha256 digest (not latest)"},
		{cfg.Apple.CPUs >= 1 && cfg.Apple.CPUs <= 64, "apple.cpus must be between 1 and 64"},
		{present(cfg.Editor), "editor must not be empty"},
		{present(cfg.OpenAction), "open_action must not be empty"},
		{filepath.IsAbs(cfg.Paths.StackDir), "paths.stack_dir must be absolute"},
		{present(cfg.GitLab.SSHBaseURL), "gitlab.ssh_base_url is required"},
		{validPort(cfg.Ports.Frontend), "ports.frontend must be between 1 and 65535"},
		{cfg.Concurrency.Repositories > 0 && cfg.Concurrency.Repositories <= 64, "concurrency.repositories must be between 1 and 64"},
		{validPort(cfg.Database.Port), "database.port must be between 1 and 65535"},
		{present(cfg.Database.LocalHost), "database.local_host is required"},
		{validPort(cfg.Database.LocalPort), "database.local_port must be between 1 and 65535"},
		{present(cfg.Database.LocalName) && present(cfg.Database.LocalUser), "database local name and user are required"},
		{cfg.Database.LocalPassword != "", "database.local_password is required"},
		{present(cfg.Database.Schema), "database.schema is required"},
		{cfg.Toolchain.JavaServices != "", "toolchain.java_services is required"},
		{cfg.Toolchain.Maven != "", "toolchain.maven is required"},
		{cfg.Toolchain.NodeDefault != "", "toolchain.node_default is required"},
		{cfg.Toolchain.PNPM != "", "toolchain.pnpm is required"},
		{cfg.Toolchain.Yarn != "", "toolchain.yarn is required"},
		{regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(cfg.Toolchain.Corepack), "toolchain.corepack must be an exact stable version (x.y.z)"},
		{cfg.Toolchain.AgentBrowser != "", "toolchain.agent_browser is required"},
		{regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(cfg.Toolchain.ChromeDevToolsMCP), "toolchain.chrome_devtools_mcp must be an exact stable version (x.y.z)"},
		{validPort(cfg.Gateway.SocksPort), "gateway.socks_port must be between 1 and 65535"},
		{present(cfg.Network.ProGetProbeURL), "network.proget_probe_url is required"},
		{!strings.ContainsAny(cfg.AWS.Profile, "[]\r\n\x00"), "aws.profile must be a single INI profile name"},
		{!strings.ContainsAny(cfg.AWS.SourceProfile, "[]\r\n\x00"), "aws.source_profile must be a single INI profile name"},
		{validPort(cfg.Fleet.Port), "fleet.port must be between 1 and 65535"},
		{cfg.VPN.Mode == "" || cfg.VPN.Mode == "none" || cfg.VPN.Mode == "external" || cfg.VPN.Mode == "managed", "vpn.mode must be empty, none, external or managed"},
		{cfg.VPN.Placement == "remote" || cfg.VPN.Placement == "local" || cfg.VPN.Placement == "native", "vpn.placement must be remote, local or native"},
		{cfg.VPN.SyntheticPrefix == "" || validSyntheticPrefix(cfg.VPN.SyntheticPrefix), "vpn.synthetic_prefix must be empty or a canonical /16 to /24 inside 198.18.0.0/15"},
		{cfg.VPN.Guards == "" || cfg.VPN.Guards == "strict-only" || cfg.VPN.Guards == "all" || cfg.VPN.Guards == "off", "vpn.guards must be strict-only, all or off"},
		{cfg.VPN.Pool.Eviction == "" || cfg.VPN.Pool.Eviction == "lru" || cfg.VPN.Pool.Eviction == "none", "vpn.pool.eviction must be lru or none"},
		{cfg.VPN.Pool.WarnPercent >= 1 && cfg.VPN.Pool.WarnPercent <= 100, "vpn.pool.warn_percent must be between 1 and 100"},
		{validProbeTargets(cfg.VPN.ProbeTargets), "vpn.probe_targets entries must be valid host:port targets"},
		{cfg.Updates.Channel == "" || cfg.Updates.Channel == "stable" || cfg.Updates.Channel == "beta" || cfg.Updates.Channel == "canary" || cfg.Updates.Channel == "local", "updates.channel must be empty, stable, beta, canary or local"},
		{cfg.Updates.ManifestURL == "" || strings.HasPrefix(cfg.Updates.ManifestURL, "https://") || strings.HasPrefix(cfg.Updates.ManifestURL, "file:///"), "updates.manifest_url must be empty or an https:// or file:/// URL"},
		{validDevSignerFingerprints(cfg.Updates.AllowDevSigners), "updates.allow_dev_signers entries must be OpenSSH SHA-256 fingerprints (SHA256:<43 base64 chars>)"},
		{cfg.Accounts.Store == "keychain" || cfg.Accounts.Store == "1password", "accounts.store must be keychain or 1password"},
		{cfg.Accounts.Store != "1password" || cfg.Accounts.OPVault != "", "accounts.op_vault must name a vault when accounts.store is 1password"},
		{cfg.AWS.Profile == "" || (present(cfg.AWS.CredentialsFile) && present(cfg.AWS.Region)), "configured AWS synchronization requires aws.credentials_file and aws.region"},
		{cfg.AWS.SourceSSH == "" || (!strings.HasPrefix(cfg.AWS.SourceSSH, "-") && !strings.ContainsAny(cfg.AWS.SourceSSH, " \t\r\n\x00")), "aws.source_ssh must be a single SSH destination"},
		{len(cfg.AWS.LoginCommand) == 0 || present(cfg.AWS.LoginCommand[0]), "aws.login_command requires a nonempty executable"},
		{present(cfg.Network.GitLabSSHHost), "network.gitlab_ssh_host is required"},
		{validPort(cfg.Network.GitLabSSHPort), "network.gitlab_ssh_port must be between 1 and 65535"},
		// The guest user and domain end up in SSH destinations and hostnames,
		// so they are held to what a name may contain.
		{cfg.Firecracker.Base.RootGiB >= 1 && cfg.Firecracker.Base.RootGiB <= 65536, "firecracker.base.root_gib must be between 1 and 65536"},
		{cfg.Firecracker.Base.DatabaseGiB >= 1 && cfg.Firecracker.Base.DatabaseGiB <= 65536, "firecracker.base.database_gib must be between 1 and 65536"},
		{cfg.Firecracker.Base.ContainersGiB >= 1 && cfg.Firecracker.Base.ContainersGiB <= 65536, "firecracker.base.containers_gib must be between 1 and 65536"},
		{cfg.Firecracker.Base.ImageSHA256 == "" || sha256DigestPattern.MatchString(cfg.Firecracker.Base.ImageSHA256) && strings.ToLower(cfg.Firecracker.Base.ImageSHA256) == cfg.Firecracker.Base.ImageSHA256, "firecracker.base.image_sha256 must be empty or a lowercase SHA-256 digest"},
		{cfg.Firecracker.Base.KernelSHA256 == "" || sha256DigestPattern.MatchString(cfg.Firecracker.Base.KernelSHA256) && strings.ToLower(cfg.Firecracker.Base.KernelSHA256) == cfg.Firecracker.Base.KernelSHA256, "firecracker.base.kernel_sha256 must be empty or a lowercase SHA-256 digest"},
		{cfg.Firecracker.Base.VMMSHA256 == "" || sha256DigestPattern.MatchString(cfg.Firecracker.Base.VMMSHA256) && strings.ToLower(cfg.Firecracker.Base.VMMSHA256) == cfg.Firecracker.Base.VMMSHA256, "firecracker.base.vmm_sha256 must be empty or a lowercase SHA-256 digest"},
		{cfg.Firecracker.CPUs >= 1 && cfg.Firecracker.CPUs <= 32, "firecracker.cpus must be between 1 and 32"},
		{cfg.Firecracker.MemoryMiB >= 128 && cfg.Firecracker.MemoryMiB <= 1048576, "firecracker.memory_mib must be between 128 and 1048576"},
		{cfg.Firecracker.HostAddress == "" || net.ParseIP(cfg.Firecracker.HostAddress) != nil && net.ParseIP(cfg.Firecracker.HostAddress).To4() != nil, "firecracker.host_address must be empty or an IPv4 address"},
	}
	for _, check := range checks {
		if !check.ok {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", check.message)
		}
	}
	if _, err := cfg.Machines.IdleDuration(); err != nil {
		return err
	}
	if _, err := cfg.Machines.MirrorRefreshDuration(); err != nil {
		return err
	}
	for _, ceiling := range []struct {
		key      string
		value    int
		min, max int
	}{
		{"extensions.untrusted.memory_mib", cfg.Extensions.Untrusted.MemoryMiB, 16, 4096},
		{"extensions.untrusted.cpu_percent", cfg.Extensions.Untrusted.CPUPercent, 10, 400},
		{"extensions.untrusted.tasks", cfg.Extensions.Untrusted.Tasks, 4, 256},
	} {
		if ceiling.value != 0 && (ceiling.value < ceiling.min || ceiling.value > ceiling.max) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s must be 0 or between %d and %d", ceiling.key, ceiling.min, ceiling.max))
		}
	}
	if cfg.Machines.MemoryMiB < 0 || (cfg.Machines.MemoryMiB > 0 && cfg.Machines.MemoryMiB < 512) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", "machines.memory_mib must be 0 (uncapped) or at least 512")
	}
	if _, err := cfg.Dashboard.RefreshDuration(); err != nil {
		return err
	}
	if _, err := cfg.Updates.CheckIntervalDuration(); err != nil {
		return err
	}
	if mirror := cfg.GitLab.MirrorURL; mirror != "" && mirror != "off" && !strings.HasPrefix(mirror, "git://") && !strings.HasPrefix(mirror, "http://") && !strings.HasPrefix(mirror, "https://") {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", "gitlab.mirror_url must be empty, off, or a git://, http:// or https:// URL")
	}
	if _, err := cfg.Toolchain.BuildTimeoutDuration(); err != nil {
		return err
	}
	if cfg.Toolchain.BuildHeadroomMiB < 0 || cfg.Toolchain.BuildHeadroomMiB > 1048576 {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", "toolchain.build_headroom_mib must be between 0 and 1048576")
	}
	if listen := strings.TrimSpace(cfg.Dashboard.Listen); listen != "" {
		if _, _, err := net.SplitHostPort(listen); err != nil {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", "dashboard.listen must be host:port such as 127.0.0.1:7070")
		}
	}
	if err := validateProbeURL(cfg.Network.ProGetProbeURL); err != nil {
		return err
	}
	if err := validateBundles(cfg); err != nil {
		return err
	}
	if err := validateDestinations(cfg.Destinations); err != nil {
		return err
	}
	if err := validateContexts(cfg.DefaultContext, cfg.Contexts); err != nil {
		return err
	}
	return nil
}

func validBundleConfigID(id string) bool {
	if id == "" || id == "." || id == ".." {
		return false
	}
	if strings.ContainsAny(id, `/\ `) {
		return false
	}
	for _, r := range id {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func validRegistryURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	return strings.HasPrefix(trimmed, "https://") || strings.HasPrefix(trimmed, "file:///")
}

func validBundleTrust(trust string) bool {
	return trust == "" || trust == "trusted" || trust == "untrusted"
}

func validRegistryKind(kind string) bool {
	return kind == "" || kind == "oci" || kind == "https" || kind == "proget" || kind == "local"
}

func validateBundles(cfg Config) error {
	for name, reg := range cfg.BundleRegistries {
		if !validBundleConfigID(name) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("bundle_registries.%s: invalid registry name", name))
		}
		if !validRegistryKind(reg.Kind) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("bundle_registries.%s.kind %q must be oci, https, proget, or local", name, reg.Kind))
		}
		if !validRegistryURL(reg.URL) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("bundle_registries.%s.url %q must start with https:// or file:///", name, reg.URL))
		}
	}
	if err := validateBundleMap("bundles", cfg.Bundles); err != nil {
		return err
	}
	for ctxName, ctxCfg := range cfg.Contexts {
		if err := validateBundleMap("contexts."+ctxName+".bundles", ctxCfg.Bundles); err != nil {
			return err
		}
	}
	return nil
}

func validateBundleMap(prefix string, bundles map[string]BundleDesiredConfig) error {
	for id, desired := range bundles {
		if !validBundleConfigID(id) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.%s: invalid bundle ID", prefix, id))
		}
		if desired.Registry != "" && strings.TrimSpace(desired.Registry) == "" {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.%s.registry must not be empty", prefix, id))
		}
		if !validBundleTrust(desired.Trust) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.%s.trust %q must be trusted or untrusted", prefix, id, desired.Trust))
		}
	}
	return nil
}

var (
	destinationNamePattern = regexp.MustCompile(`^[a-z0-9-.]{1,32}$`)
	dnsLabelPattern        = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	allDigitsPattern       = regexp.MustCompile(`^[0-9]+$`)
	hexLiteralPattern      = regexp.MustCompile(`^0[xX][0-9a-fA-F]+$`)
)

func validDestinationName(name string) bool {
	if !destinationNamePattern.MatchString(name) {
		return false
	}
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	return true
}

func isNumericOrHexLabel(label string) bool {
	return allDigitsPattern.MatchString(label) || hexLiteralPattern.MatchString(label)
}

func isPlainDestinationPath(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "\\") {
		return false
	}
	for seg := range strings.SplitSeq(path, "/") {
		if seg == ".." {
			return false
		}
	}
	lower := strings.ToLower(path)
	return !strings.Contains(lower, "%2e") && !strings.Contains(lower, "%2f") && !strings.Contains(lower, "%5c")
}

func validateDestinationBase(raw string) error {
	if raw == "" {
		return fmt.Errorf("base must not be empty")
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '\\' {
			return fmt.Errorf("base must not contain whitespace, control characters, or backslashes")
		}
	}
	rest, ok := strings.CutPrefix(raw, "https://")
	if !ok {
		return fmt.Errorf("base must start with https://")
	}
	if strings.ContainsAny(rest, "@?#") {
		return fmt.Errorf("base must not contain userinfo, query, or fragment")
	}
	authority, pathSuffix, hasPath := strings.Cut(rest, "/")
	if authority == "" {
		return fmt.Errorf("base has an empty host")
	}
	if strings.Contains(authority, ":") {
		return fmt.Errorf("base must not specify an explicit port")
	}
	if strings.HasSuffix(authority, ".") {
		return fmt.Errorf("base must not have a trailing dot on the host")
	}
	for i := 0; i < len(authority); i++ {
		if authority[i] >= 0x80 {
			return fmt.Errorf("base host %q must contain only ASCII characters", authority)
		}
	}
	host := strings.ToLower(authority)
	if len(host) > 253 || strings.HasSuffix(host, ".") || !strings.Contains(host, ".") {
		return fmt.Errorf("base must use a valid multi-label DNS hostname")
	}
	if net.ParseIP(host) != nil {
		return fmt.Errorf("base must use a valid DNS hostname (no IP literals)")
	}
	labels := strings.Split(host, ".")
	allNumeric := true
	for _, label := range labels {
		if !dnsLabelPattern.MatchString(label) {
			return fmt.Errorf("base host %q contains invalid DNS label %q", host, label)
		}
		if !isNumericOrHexLabel(label) {
			allNumeric = false
		}
	}
	last := labels[len(labels)-1]
	if isNumericOrHexLabel(last) || allNumeric {
		return fmt.Errorf("base must use a valid DNS hostname (no IP literals)")
	}
	if hasPath && !isPlainDestinationPath("/"+pathSuffix) {
		return fmt.Errorf("base path must not contain .. segments or escaped dot/slash sequences")
	}
	return nil
}

func validateDestinations(destinations map[string]DestinationOverride) error {
	for name, dest := range destinations {
		if !validDestinationName(name) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("destinations.%s: invalid destination name (must match ^[a-z0-9-.]{1,32}$ with no leading/trailing dot or '..')", name))
		}
		if err := validateDestinationBase(dest.Base); err != nil {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("destinations.%s.base %q: %s", name, dest.Base, err.Error()))
		}
	}
	return nil
}

// validPort reports whether port is a usable TCP port number.
func validDevSignerFingerprints(fps []string) bool {
	for _, fp := range fps {
		encoded, ok := strings.CutPrefix(fp, "SHA256:")
		if !ok || len(encoded) != 43 {
			return false
		}
		for i := 0; i < len(encoded); i++ {
			c := encoded[i]
			isValid := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/'
			if !isValid {
				return false
			}
		}
		decoded, err := base64.RawStdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(decoded) != sha256.Size {
			return false
		}
	}
	return true
}

func validPort(port int) bool { return port > 0 && port <= 65535 }

func validSyntheticPrefix(value string) bool {
	p, err := netip.ParsePrefix(value)
	if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 16 || p.Bits() > 24 {
		return false
	}
	return netip.MustParsePrefix("198.18.0.0/15").Contains(p.Addr())
}

func validProbeTargets(targets []string) bool {
	for _, target := range targets {
		host, portStr, err := net.SplitHostPort(target)
		if err != nil || strings.TrimSpace(host) == "" {
			return false
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || !validPort(port) {
			return false
		}
	}
	return true
}

// present reports whether a required text setting has more than whitespace.
func present(value string) bool { return strings.TrimSpace(value) != "" }

// validateProbeURL checks network.proget_probe_url. Its host is not only
// fetched: the gateway resolves it on the Mac over ssh and provisioning writes
// it into the guests' /etc/hosts and into machine.env, which guest shells
// source. net/url does not constrain it -- it accepts ; $ & > < ' " * ( ) in a
// URL host and returns them verbatim from Hostname() -- so the host is checked
// against probeHostPattern here.
//
// A port is allowed and is not part of the check: Hostname() strips it. IPv4
// literals satisfy the pattern and are accepted; IPv6 literals do not, because
// Hostname() unwraps the brackets and the remaining colons are rejected, which
// also keeps the /etc/hosts line and the ssh argument unambiguous.
func validateProbeURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", "network.proget_probe_url must be an http or https URL")
	}
	if !probeHostPattern.MatchString(parsed.Hostname()) {
		// Not "is not a host name": the pattern is not a hostname grammar, and
		// saying so would misdescribe both what is checked and why.
		return clierror.New("SW_CONFIG_VALIDATION_FAILED",
			fmt.Sprintf("network.proget_probe_url host %q is not safe for gateway resolution: use at most 253 letters, digits, dots, dashes or underscores", parsed.Hostname()))
	}
	return nil
}

// probeHostPattern bounds a probe URL's host to letters, digits, dot, dash and
// underscore. The leading character plus the {0,252} tail give a maximum total
// length of 253, the longest a DNS name can be in presentation form. It is not
// a hostname grammar -- it does not check label lengths or reject a trailing
// dash -- only a guarantee that the value carries no shell, /etc/hosts or
// ssh-option punctuation. It mirrors gateway.probeHostPattern, which drops a
// host the same way at the point of use, rather than importing that package
// here; the two must stay in step, bound included.
var probeHostPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)
