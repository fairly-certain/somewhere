// Package localgw implements the thin local-first OS attachment for Somewhere's
// multi-VPN router: a slice-63 RFC 2544 TUN interface, a source-IP-locked gVisor
// TCP/DNS forwarder, and zero-cgo OS Split-DNS registration.
package localgw

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

const (
	// HostLocalSupernet is Somewhere's Layer 1 host-local RFC 2544 supernet.
	HostLocalSupernet = "198.19.0.0/16"
	// ControlSlice is slice 63 (198.19.252.0/22), reserved out of hostname allocation.
	ControlSlice = "198.19.252.0/22"
	// DefaultHostIP is the host TUN address and the ONLY accepted Layer 1 source IP.
	DefaultHostIP = "198.19.252.1"
	// DefaultDNSIP is the in-gVisor DNS responder address, distinct from HostIP so
	// Linux local delivery routes :53 into the TUN rather than bypassing gVisor.
	DefaultDNSIP = "198.19.252.2"
	// DefaultMTU balances fragmentation headroom with >640 MB/s macOS throughput.
	DefaultMTU = 1400
	// DefaultDNSTTL is the short Layer 1 synthetic TTL for rapid expiry on crash/disconnect.
	DefaultDNSTTL uint32 = 5
	// DefaultDirectDNSTTL is the TTL returned for protected endpoints and direct domains.
	DefaultDirectDNSTTL uint32 = 30
	// DefaultLinuxTunName is the Linux TUN interface name for Layer 1 local attachment.
	DefaultLinuxTunName = "sw-local0"
	// DefaultLinuxRulePriority places 198.19.0.0/16 ahead of Tailscale's table 52 (prio 5270).
	DefaultLinuxRulePriority = 5200
	// CodeUpstreamDNSMissing is surfaced when a profile has no static or pushed corporate DNS.
	CodeUpstreamDNSMissing = "SW_VPN_UPSTREAM_DNS_MISSING"
	// CodeCaptivePortal is surfaced when a captive portal blocks VPN auto-reconnect.
	CodeCaptivePortal = "SW_VPN_CAPTIVE_PORTAL"
)

const (
	// RecoveryIdle indicates no wake or roam recovery action is in flight.
	RecoveryIdle = "idle"
	// RecoveryRecovering indicates a wake or network-change recovery pass is running.
	RecoveryRecovering = "recovering"
	// RecoveryCaptivePortal indicates a captive portal blocked VPN auto-reconnect.
	RecoveryCaptivePortal = "captive_portal"
	// RecoveryCooldown indicates the wake recovery budget was exhausted for a failing profile.
	RecoveryCooldown = "cooldown"
)

const (
	// ModeTUN indicates the local TUN and OS Split DNS are attached and enforcing.
	ModeTUN = "tun"
	// ModeInactive indicates local TUN attachment is idle with no active split-DNS domains.
	ModeInactive = "inactive"
	// ModeProxyOnly indicates local TUN/OS DNS attachment is unavailable or disabled.
	ModeProxyOnly = "proxy_only"
	// ModeDegraded indicates attachment was attempted but encountered an error.
	ModeDegraded = "degraded"
)

var (
	// ErrNoCorporateDNS indicates a profile has neither static nor pushed corporate DNS.
	ErrNoCorporateDNS = errors.New(CodeUpstreamDNSMissing + ": no corporate DNS server configured or pushed for profile")
	// ErrNoRoute indicates no connected profile owns the queried hostname.
	ErrNoRoute = errors.New("no matching VPN profile for host")
	// ErrStaleMapping indicates a synthetic IP mapping no longer matches the owning profile or generation.
	ErrStaleMapping = errors.New("synthetic IP mapping is stale")
	// ErrRouteConflict indicates an existing non-default host route overlaps HostLocalSupernet.
	ErrRouteConflict = errors.New("host route overlaps " + HostLocalSupernet)
	// ErrUnsupportedResolver indicates the host OS resolver cannot accept per-link routing domains.
	ErrUnsupportedResolver = errors.New("unsupported host OS resolver configuration")
)

var (
	supernetPrefix     = netip.MustParsePrefix(HostLocalSupernet)
	controlSlicePrefix = netip.MustParsePrefix(ControlSlice)
)

// LocalRouter is the narrow router contract consumed by localgw.
// Implementations MUST NOT fall back to a default profile for unlisted domains
// and MUST NOT fall back to a public DNS server (such as 9.9.9.9) when a
// profile lacks corporate DNS.
type LocalRouter interface {
	RouteLocked(host string) (profileID string, policyGen uint64, err error)
	DialHostViaLocked(ctx context.Context, profileID string, policyGen uint64, host, network, address string) (net.Conn, error)
	UpstreamDNSForProfile(profileID string) (netip.Addr, error)
	ProtectedEndpoints() []string
	ListConnectedDomains() []string
}

// DirectResolver resolves protected VPN endpoints and direct-domain exceptions
// via the host's primary non-tunnel DNS path.
type DirectResolver func(ctx context.Context, host string) ([]netip.Addr, error)

// Config configures a localgw Gateway and Manager.
type Config struct {
	Supernet     netip.Prefix
	ControlSlice netip.Prefix
	HostIP       netip.Addr
	DNSIP        netip.Addr
	MTU          int
	DNSTTL       uint32
	DirectDNSTTL uint32
	TunName      string
	RulePriority int
}

// DefaultConfig returns the canonical slice-63 configuration.
func DefaultConfig() Config {
	return Config{
		Supernet:     supernetPrefix,
		ControlSlice: controlSlicePrefix,
		HostIP:       netip.MustParseAddr(DefaultHostIP),
		DNSIP:        netip.MustParseAddr(DefaultDNSIP),
		MTU:          DefaultMTU,
		DNSTTL:       DefaultDNSTTL,
		DirectDNSTTL: DefaultDirectDNSTTL,
		TunName:      DefaultLinuxTunName,
		RulePriority: DefaultLinuxRulePriority,
	}
}

// Normalize applies defaults and validates all invariants.
func (c *Config) Normalize() error {
	if !c.Supernet.IsValid() {
		c.Supernet = supernetPrefix
	}
	if !c.ControlSlice.IsValid() {
		c.ControlSlice = controlSlicePrefix
	}
	if !c.HostIP.IsValid() {
		c.HostIP = netip.MustParseAddr(DefaultHostIP)
	}
	if !c.DNSIP.IsValid() {
		c.DNSIP = netip.MustParseAddr(DefaultDNSIP)
	}
	if c.MTU <= 0 {
		c.MTU = DefaultMTU
	}
	if c.MTU < 576 || c.MTU > 65535 {
		return fmt.Errorf("mtu %d out of range [576, 65535]", c.MTU)
	}
	if c.DNSTTL == 0 {
		c.DNSTTL = DefaultDNSTTL
	}
	if c.DirectDNSTTL == 0 {
		c.DirectDNSTTL = DefaultDirectDNSTTL
	}
	if strings.TrimSpace(c.TunName) == "" {
		c.TunName = DefaultLinuxTunName
	}
	if c.RulePriority <= 0 {
		c.RulePriority = DefaultLinuxRulePriority
	}
	c.Supernet = c.Supernet.Masked()
	c.ControlSlice = c.ControlSlice.Masked()
	if !c.Supernet.Addr().Is4() || !c.ControlSlice.Addr().Is4() {
		return errors.New("supernet and control slice must be IPv4 CIDRs")
	}
	if !c.HostIP.Is4() || !c.DNSIP.Is4() {
		return errors.New("host IP and DNS IP must be IPv4 addresses")
	}
	if c.HostIP == c.DNSIP {
		return fmt.Errorf("host IP (%s) and DNS IP (%s) must be distinct", c.HostIP, c.DNSIP)
	}
	if !c.ControlSlice.Contains(c.HostIP) || !c.ControlSlice.Contains(c.DNSIP) {
		return fmt.Errorf("host IP (%s) and DNS IP (%s) must be inside control slice %s", c.HostIP, c.DNSIP, c.ControlSlice)
	}
	if !c.Supernet.Contains(c.HostIP) || !c.Supernet.Contains(c.DNSIP) {
		return fmt.Errorf("host IP (%s) and DNS IP (%s) must be inside supernet %s", c.HostIP, c.DNSIP, c.Supernet)
	}
	return nil
}

// CIDRRoute binds a vetted IPv4 CIDR prefix to an owning VPN profile and policy generation.
type CIDRRoute struct {
	Prefix    netip.Prefix `json:"prefix"`
	ProfileID string       `json:"profile_id"`
	PolicyGen uint64       `json:"policy_gen"`
}

// DesiredPolicy describes the Layer 1 split-DNS and CIDR routing state pushed to Manager.Sync.
type DesiredPolicy struct {
	Revision           uint64      `json:"revision"`
	Domains            []string    `json:"domains"`
	DirectDomains      []string    `json:"direct_domains"`
	Routes             []CIDRRoute `json:"routes,omitempty"`
	DomainProfiles     []string    `json:"domain_profiles,omitempty"`
	ActiveProfiles     []string    `json:"active_profiles,omitempty"`
	MissingDNSProfiles []string    `json:"missing_dns_profiles,omitempty"`
}

// Status is the wire-visible status returned by GET /v1/local-gateway.
type Status struct {
	Running            bool              `json:"running"`
	Healthy            bool              `json:"healthy"`
	Mode               string            `json:"mode"`
	HostIP             string            `json:"host_ip"`
	DNSIP              string            `json:"dns_ip"`
	TunName            string            `json:"tun_name,omitempty"`
	Domains            []string          `json:"domains"`
	DirectDomains      []string          `json:"direct_domains"`
	Routes             []string          `json:"routes,omitempty"`
	RouteOwners        map[string]string `json:"route_owners,omitempty"`
	RejectedRoutes     []string          `json:"rejected_routes,omitempty"`
	ActiveProfiles     []string          `json:"active_profiles,omitempty"`
	MissingDNSProfiles []string          `json:"missing_dns_profiles,omitempty"`
	PolicyRevision     uint64            `json:"policy_revision"`
	RecoveryState      string            `json:"recovery_state,omitempty"`
	LastRecoveryReason string            `json:"last_recovery_reason,omitempty"`
	DegradedReason     string            `json:"degraded_reason,omitempty"`
	LastError          string            `json:"last_error,omitempty"`
}

func defaultDirectResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	return NewPhysicalDirectResolver()(ctx, host)
}

func dedupSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func normalizeDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "*.")
	return strings.Trim(d, ".")
}

func domainMatches(host, suffix string) bool {
	return host != "" && suffix != "" && (host == suffix || strings.HasSuffix(host, "."+suffix))
}

func dedupSortedDomains(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		d := normalizeDomain(raw)
		if d == "" {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	slices.Sort(out)
	return out
}
