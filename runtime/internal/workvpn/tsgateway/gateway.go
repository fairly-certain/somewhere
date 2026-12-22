// Package tsgateway provides the optional, anywhere-deployable Tailscale Split-Tunnel
// Gateway on top of multivpn.Manager and Gateway. Any host (Linux via
// netns dial bridge, macOS via utun/userspace, or a remote VM) can opt into serving
// split DNS (:53) and the 198.19.0.0/16 synthetic proxy over tsnet to the tailnet.
package tsgateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"tailscale.com/tsnet"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/netns"
)

// Placement names where the optional Tailscale Split-Tunnel Gateway runs.
type Placement string

const (
	PlacementOff        Placement = "off"
	PlacementLocalLinux Placement = "local-linux"
	PlacementLocalMacOS Placement = "local-macos"
	PlacementRemote     Placement = "remote"
)

// ParsePlacement normalizes a gateway placement string (defaulting empty to off).
func ParsePlacement(raw string) (Placement, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "off", "none":
		return PlacementOff, nil
	case "local-linux", "local_linux":
		return PlacementLocalLinux, nil
	case "local-macos", "local_macos", "native":
		return PlacementLocalMacOS, nil
	case "remote":
		return PlacementRemote, nil
	default:
		return "", fmt.Errorf("unknown gateway placement %q (use off, local-linux, local-macos, or remote)", raw)
	}
}

// LocalPlacementForOS returns the canonical local gateway placement for the current OS.
func LocalPlacementForOS() Placement {
	if runtime.GOOS == "darwin" {
		return PlacementLocalMacOS
	}
	return PlacementLocalLinux
}

// Options configures one optional Tailscale Split-Tunnel Gateway backed by multivpn.Manager.
type Options struct {
	Hostname        string
	StateDir        string
	TSNetDir        string // Optional override for tsnet.Server.Dir (used for staged re-auth).
	AuthKey         string
	ProfileID       string
	SyntheticPrefix string
	DNSUpstream     string
	DNSMode         string // "auto" (default) or "vpn_only"
	Domains         []string
	Log             io.Writer
	IgnoreEnvAuth   bool
}

// Status summarizes the live state of the optional Tailscale Split-Tunnel Gateway.
type Status struct {
	Enabled         bool                `json:"enabled"`
	Placement       Placement           `json:"placement"`
	Hostname        string              `json:"hostname,omitempty"`
	TailnetIP       string              `json:"tailnet_ip,omitempty"`
	AuthURL         string              `json:"auth_url,omitempty"`
	SyntheticPrefix string              `json:"synthetic_prefix,omitempty"`
	ActiveProfile   string              `json:"active_profile,omitempty"`
	IsolationMode   netns.IsolationMode `json:"isolation_mode,omitempty"`
	SplitDNSDomains []string            `json:"split_dns_domains,omitempty"`
	LastError       string              `json:"last_error,omitempty"`
}

// TunnelRouter is the narrow routing and dialing contract required by Bridge
// and Manager. Both *multivpn.Manager and sw-netd's router adapter satisfy it.
type TunnelRouter interface {
	DialVia(ctx context.Context, profileID, network, address string) (net.Conn, error)
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	Route(hostOrIP string) (string, multivpn.Tunnel, error)
	List() []multivpn.TunnelStatus
}

// HostTunnelRouter is an optional extension of TunnelRouter for routers that
// enforce hostname-based allowlists when dialing a resolved destination IP
// on behalf of an admitted corporate hostname.
type HostTunnelRouter interface {
	TunnelRouter
	DialHostVia(ctx context.Context, profileID, host, network, address string) (net.Conn, error)
}

var _ TunnelRouter = (*multivpn.Manager)(nil)

func isNilTunnelRouter(r TunnelRouter) bool {
	if r == nil {
		return true
	}
	v := reflect.ValueOf(r)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// Bridge plugs a TunnelRouter into Gateway so any active VPN profile
// (OpenVPN in Linux netns, WireGuard/gVisor, OpenConnect, etc.) can be shared
// cleanly as a split-tunnel gateway over Tailscale without duplicating DNS/proxy code.
type Bridge struct {
	manager     TunnelRouter
	opts        Options
	explicitDNS string

	mu        sync.RWMutex
	domains   []string
	tailnetIP string
	authURL   string
	lastError string
	running   bool
}

const (
	// dynamicDNSSentinelIP is an RFC 5737 TEST-NET-1 placeholder passed to
	// Gateway so Bridge.dialForGateway resolves the live upstream DNS
	// server dynamically on every lookup instead of freezing startup state.
	dynamicDNSSentinelIP   = "192.0.2.53"
	dynamicDNSSentinelAddr = "192.0.2.53:53"
)

// ErrNoVPNUpstreamDNS is returned when dns_mode is "vpn_only" and no explicit,
// profile-configured, or VPN-pushed upstream DNS server is currently available.
var ErrNoVPNUpstreamDNS = errors.New("SW_VPN_DNS_UNAVAILABLE: no VPN upstream DNS available in vpn_only mode")

// NewBridge creates a Tailscale Split-Tunnel Gateway bridge over manager.
func NewBridge(manager TunnelRouter, opts Options) (*Bridge, error) {
	if isNilTunnelRouter(manager) {
		return nil, errors.New("tsgateway: tunnel router is required")
	}
	multivpn.SetBridgeDialer(netns.DialViaBridge)
	if strings.TrimSpace(opts.Hostname) == "" {
		opts.Hostname = "sw-vpn-gw"
	}
	if strings.TrimSpace(opts.SyntheticPrefix) == "" {
		opts.SyntheticPrefix = workvpn.DefaultLocalGatewayPrefix
	}
	if _, err := netip.ParsePrefix(opts.SyntheticPrefix); err != nil {
		return nil, fmt.Errorf("tsgateway: invalid synthetic prefix %q: %w", opts.SyntheticPrefix, err)
	}
	if strings.TrimSpace(opts.DNSMode) == "" {
		opts.DNSMode = "auto"
	} else {
		mode, err := parseDNSMode(opts.DNSMode)
		if err != nil {
			return nil, err
		}
		opts.DNSMode = mode
	}
	explicitDNS := strings.TrimSpace(opts.DNSUpstream)
	if explicitDNS != "" {
		if _, err := netip.ParseAddr(explicitDNS); err != nil {
			return nil, fmt.Errorf("tsgateway: invalid dns upstream %q: %w", opts.DNSUpstream, err)
		}
	} else if opts.DNSMode != "vpn_only" {
		opts.DNSUpstream = "9.9.9.9"
	}
	return &Bridge{
		manager:     manager,
		opts:        opts,
		explicitDNS: explicitDNS,
		domains:     append([]string(nil), opts.Domains...),
	}, nil
}

func parseDNSMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "auto":
		return "auto", nil
	case "vpn_only", "vpn-only":
		return "vpn_only", nil
	default:
		return "", fmt.Errorf("tsgateway: invalid dns_mode %q (want auto or vpn_only)", raw)
	}
}

// SetDomains updates the configured Split-DNS domain list on a live bridge.
func (b *Bridge) SetDomains(domains []string) {
	b.mu.Lock()
	b.domains = append([]string(nil), domains...)
	b.mu.Unlock()
}

// SetDNSMode validates and updates the DNS mode ("auto" or "vpn_only") on a live bridge.
func (b *Bridge) SetDNSMode(mode string) error {
	normalized, err := parseDNSMode(mode)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.opts.DNSMode = normalized
	b.mu.Unlock()
	return nil
}

// DNSMode returns the bridge's current DNS mode ("auto" or "vpn_only").
func (b *Bridge) DNSMode() string {
	b.mu.RLock()
	mode := b.opts.DNSMode
	b.mu.RUnlock()
	return mode
}

func (b *Bridge) desiredConfig() desiredGatewayConfig {
	b.mu.RLock()
	domains := append([]string(nil), b.domains...)
	dnsMode := b.opts.DNSMode
	b.mu.RUnlock()
	return desiredGatewayConfig{
		Enabled:         true,
		Hostname:        b.opts.Hostname,
		ProfileID:       b.opts.ProfileID,
		SyntheticPrefix: b.opts.SyntheticPrefix,
		DNSUpstream:     b.explicitDNS,
		DNSMode:         dnsMode,
		Domains:         domains,
	}
}

// snapshotOptions returns a copy of the bridge's live configuration suitable for
// restarting the bridge on its persisted tsnet identity (with AuthKey and TSNetDir cleared).
func (b *Bridge) snapshotOptions() Options {
	b.mu.RLock()
	domains := append([]string(nil), b.domains...)
	dnsMode := b.opts.DNSMode
	b.mu.RUnlock()
	opts := b.opts
	opts.DNSUpstream = b.explicitDNS
	opts.DNSMode = dnsMode
	opts.Domains = domains
	opts.AuthKey = ""
	opts.TSNetDir = ""
	return opts
}

func resolveStateDir(configured string) (string, error) {
	stateDir := strings.TrimSpace(configured)
	if stateDir != "" {
		return stateDir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		if u, uErr := user.Current(); uErr == nil && strings.TrimSpace(u.HomeDir) != "" {
			home = u.HomeDir
		} else {
			return "", err
		}
	}
	return filepath.Join(home, ".local", "state", "somewhere", "vpns", "tsgateway"), nil
}

func (b *Bridge) effectiveTSNetDir() (string, error) {
	if override := strings.TrimSpace(b.opts.TSNetDir); override != "" {
		return override, nil
	}
	stateDir, err := resolveStateDir(b.opts.StateDir)
	if err != nil {
		return "", err
	}
	return filepath.Join(stateDir, "tsnet"), nil
}

// Dial routes upstream DNS/TCP traffic through either the pinned VPN profile or
// multivpn.Manager's domain/CIDR router.
func (b *Bridge) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if id := strings.TrimSpace(b.opts.ProfileID); id != "" {
		return b.manager.DialVia(ctx, id, network, address)
	}
	return b.manager.DialContext(ctx, network, address)
}

// dialForGateway wraps Dial for Gateway so DNS lookups targeting the
// dynamicDNSSentinelAddr placeholder are always routed to the latest
// effectiveDNSUpstream() (or fail closed with ErrNoVPNUpstreamDNS in vpn_only mode).
func (b *Bridge) dialForGateway(ctx context.Context, network, address string) (net.Conn, error) {
	if address == dynamicDNSSentinelAddr {
		upstream := parseSafeUpstreamIPv4(b.effectiveDNSUpstream())
		if upstream == "" {
			return nil, ErrNoVPNUpstreamDNS
		}
		address = net.JoinHostPort(upstream, "53")
	}
	return b.Dial(ctx, network, address)
}

// dialForOwner dials upstream DNS (when address == dynamicDNSSentinelAddr) or
// proxied TCP traffic directly through ownerID without re-routing, keeping DNS
// exchange, cache keying, and TCP dialing pinned to a single consistent profile.
func (b *Bridge) dialForOwner(ctx context.Context, ownerID, network, address string) (net.Conn, error) {
	id := strings.TrimSpace(ownerID)
	if pinned := strings.TrimSpace(b.opts.ProfileID); pinned != "" {
		id = pinned
	}
	if id == "" {
		return b.dialForGateway(ctx, network, address)
	}
	if address == dynamicDNSSentinelAddr {
		upstream := parseSafeUpstreamIPv4(b.selectDNSUpstreamForProfile(id))
		if upstream == "" {
			return nil, ErrNoVPNUpstreamDNS
		}
		address = net.JoinHostPort(upstream, "53")
	}
	return b.manager.DialVia(ctx, id, network, address)
}

// dialForOwnerHost dials a proxied TCP flow bound to ownerID while preserving
// host so HostTunnelRouter implementations can enforce per-profile AllowHosts.
func (b *Bridge) dialForOwnerHost(ctx context.Context, ownerID, host, network, address string) (net.Conn, error) {
	qname := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if qname != "" && !b.servesHost(qname) {
		return nil, fmt.Errorf("%w: %q is not admitted by any active gateway domain", multivpn.ErrNoRoute, qname)
	}
	effectiveOwner := strings.TrimSpace(ownerID)
	if pinned := strings.TrimSpace(b.opts.ProfileID); pinned != "" {
		effectiveOwner = pinned
	}
	if effectiveOwner != "" && qname != "" && address != dynamicDNSSentinelAddr {
		if hr, ok := b.manager.(HostTunnelRouter); ok {
			return hr.DialHostVia(ctx, effectiveOwner, qname, network, address)
		}
	}
	return b.dialForOwner(ctx, effectiveOwner, network, address)
}

// dialForHost preserves domain ownership end-to-end across both upstream DNS queries
// (address == dynamicDNSSentinelAddr, host == qname) and proxied TCP flows (host ==
// original hostname from AddressBook, address == resolved IP:port).
func (b *Bridge) dialForHost(ctx context.Context, host, network, address string) (net.Conn, error) {
	qname := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if qname != "" && !b.servesHost(qname) {
		return nil, fmt.Errorf("%w: %q is not admitted by any active gateway domain", multivpn.ErrNoRoute, qname)
	}
	if pinned := strings.TrimSpace(b.opts.ProfileID); pinned != "" {
		if qname != "" && address != dynamicDNSSentinelAddr {
			if hr, ok := b.manager.(HostTunnelRouter); ok {
				return hr.DialHostVia(ctx, pinned, qname, network, address)
			}
		}
		return b.dialForOwner(ctx, pinned, network, address)
	}
	if qname == "" {
		return b.dialForGateway(ctx, network, address)
	}

	ownerID, _, err := b.manager.Route(qname)
	if err != nil {
		return nil, err
	}
	if address != dynamicDNSSentinelAddr {
		if hr, ok := b.manager.(HostTunnelRouter); ok {
			return hr.DialHostVia(ctx, ownerID, qname, network, address)
		}
	}

	return b.dialForOwner(ctx, ownerID, network, address)
}

func (b *Bridge) ownerForHost(host string) string {
	qname := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if qname == "" || !b.servesHost(qname) {
		return ""
	}
	if pinned := strings.TrimSpace(b.opts.ProfileID); pinned != "" {
		return pinned
	}
	ownerID, _, err := b.manager.Route(qname)
	if err != nil {
		return ""
	}
	return ownerID
}

func (b *Bridge) servesHost(qname string) bool {
	cleaned := strings.ToLower(strings.Trim(strings.TrimSpace(qname), "."))
	if cleaned == "" {
		return false
	}
	if b.isHostDisabled(cleaned) {
		return false
	}
	for _, suffix := range b.ServedDomains() {
		if cleaned == suffix || strings.HasSuffix(cleaned, "."+suffix) {
			return true
		}
	}
	return false
}

// isHostDisabled reports whether a non-admitted (disabled, disconnected) profile claims
// a more-specific (or unowned equally-specific) suffix matching cleaned than any admitted
// profile on this bridge.
func (b *Bridge) isHostDisabled(cleaned string) bool {
	profiles := b.manager.List()
	bestDisabled := -1
	bestAdmitted := -1
	for _, st := range profiles {
		admitted := profileAdmittedForGateway(st)
		if !admitted {
			for _, raw := range st.Domains {
				d := normalizeGatewaySuffix(raw)
				if d != "" && (cleaned == d || strings.HasSuffix(cleaned, "."+d)) && len(d) > bestDisabled {
					bestDisabled = len(d)
				}
			}
			continue
		}
		if b.opts.ProfileID != "" && st.ID != b.opts.ProfileID {
			continue
		}
		for _, raw := range st.Domains {
			d := normalizeGatewaySuffix(raw)
			if d != "" && (cleaned == d || strings.HasSuffix(cleaned, "."+d)) && len(d) > bestAdmitted {
				bestAdmitted = len(d)
			}
		}
	}
	return bestDisabled >= 0 && bestAdmitted < bestDisabled
}

// gatewayConfig builds the Gateway startup configuration with the dynamic
// DNS sentinel address so the gateway starts cleanly even before OpenVPN pushes DNS
// (including in vpn_only mode) and picks up upstream DNS updates on every query.
func (b *Bridge) gatewayConfig() workvpn.Config {
	cfg := b.WorkVPNConfig()
	sentinelIP := netip.MustParseAddr(dynamicDNSSentinelIP)
	cfg.DNSServer = dynamicDNSSentinelIP
	covered := false
	for _, r := range cfg.Routes {
		if p, err := netip.ParsePrefix(r); err == nil && p.Contains(sentinelIP) {
			covered = true
			break
		}
	}
	if !covered {
		cfg.Routes = append(cfg.Routes, dynamicDNSSentinelIP+"/32")
	}
	if len(cfg.AdvertisedRoutes()) == 0 {
		cfg.Routes = append(cfg.Routes, b.opts.SyntheticPrefix)
	}
	return cfg
}

// WorkVPNConfig builds the validated workvpn.Config from the bridge's current options
// and active multivpn profile domains, selecting the upstream DNS resolver strictly by
// tier (explicit/profile DNS -> OpenVPN PUSH_REPLY DNS -> host physical DNS -> 9.9.9.9).
func (b *Bridge) WorkVPNConfig() workvpn.Config {
	domains := b.effectiveDomains()
	routes := b.effectiveRoutes()
	dnsUpstream := b.effectiveDNSUpstream()
	dnsIP, dnsErr := netip.ParseAddr(dnsUpstream)
	if dnsErr == nil && dnsIP.Is4() {
		covered := false
		for _, r := range routes {
			if p, pErr := netip.ParsePrefix(r); pErr == nil && p.Contains(dnsIP) {
				covered = true
				break
			}
		}
		if !covered {
			routes = append(routes, dnsIP.String()+"/32")
		}
	}
	// Hostname-only split-tunnel profiles may not declare explicit CIDR routes; ensure
	// AdvertisedRoutes() is non-empty by including the synthetic prefix when only the DNS
	// host route is present.
	hasNonDNSRoute := false
	for _, r := range routes {
		if dnsErr != nil || r != dnsIP.String()+"/32" {
			hasNonDNSRoute = true
			break
		}
	}
	if !hasNonDNSRoute {
		routes = append(routes, b.opts.SyntheticPrefix)
	}
	dnsDomains := domains
	if len(dnsDomains) == 0 {
		dnsDomains = []string{"work.invalid"}
	}
	directDNS := workvpn.DefaultDirectDNSServer
	if directDNS == dnsUpstream {
		directDNS = "8.8.8.8"
	}
	cfg := workvpn.Config{
		Username:        "sw-vpnd",
		Routes:          routes,
		DNSServer:       dnsUpstream,
		DNSDomains:      dnsDomains,
		DirectDNSServer: directDNS,
		SyntheticPrefix: b.opts.SyntheticPrefix,
		ProxyDomains:    domains,
	}
	for _, st := range b.manager.List() {
		if b.opts.ProfileID != "" && st.ID != b.opts.ProfileID {
			continue
		}
		host := strings.TrimSpace(st.Endpoint)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
		if host == "" {
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		exactRule := false
		for _, rule := range cfg.ProxyDomains {
			if rule == host {
				exactRule = true
				break
			}
		}
		if exactRule {
			continue
		}
		cfg, _ = workvpn.ProtectEndpoint(cfg, host)
	}
	return b.answerPubliclyWhileOff(cfg)
}

// answerPubliclyWhileOff turns the rules of VPNs that are off into direct ones. The tailnet sends
// every lookup under a shared domain here, so refusing them while the VPN is off would take the
// organisation's public sites away from every device sharing was meant to help. A VPN that is
// connecting or signing in again keeps its rules: its names should wait for it, not go elsewhere.
func (b *Bridge) answerPubliclyWhileOff(cfg workvpn.Config) workvpn.Config {
	if b.DNSMode() == "vpn_only" {
		return cfg
	}
	off := map[string]bool{}
	for _, st := range b.manager.List() {
		if b.opts.ProfileID != "" && st.ID != b.opts.ProfileID {
			continue
		}
		stopped := st.State == multivpn.StateDisconnected || st.State == multivpn.StateFailed ||
			st.State == multivpn.StateAuthFailed || st.State == multivpn.StateOff
		for _, raw := range st.Domains {
			if d := normalizeGatewaySuffix(raw); d != "" {
				if wasOff, seen := off[d]; !seen || wasOff {
					off[d] = stopped
				}
			}
		}
	}
	proxied := make([]string, 0, len(cfg.ProxyDomains))
	direct := slices.Clone(cfg.DirectDomains)
	for _, rule := range cfg.ProxyDomains {
		if off[rule] && !slices.Contains(direct, rule) {
			direct = append(direct, rule)
			continue
		}
		proxied = append(proxied, rule)
	}
	cfg.ProxyDomains, cfg.DirectDomains = proxied, direct
	return cfg
}

func (b *Bridge) effectiveDNSUpstream() string {
	return selectTieredDNSUpstream(
		b.explicitDNS,
		b.manager.List(),
		b.opts.ProfileID,
		b.DNSMode(),
	)
}

func (b *Bridge) selectDNSUpstreamForProfile(profileID string) string {
	return selectTieredDNSUpstream(
		b.explicitDNS,
		b.manager.List(),
		profileID,
		b.DNSMode(),
	)
}

func selectTieredDNSUpstream(
	explicitDNS string,
	profiles []multivpn.TunnelStatus,
	pinnedProfile string,
	dnsMode string,
) string {
	// Tier 1: Explicit bridge DNS override or profile-configured DNS.
	if ip := parseSafeUpstreamIPv4(explicitDNS); ip != "" {
		return ip
	}
	for _, st := range profiles {
		if pinnedProfile != "" && st.ID != pinnedProfile {
			continue
		}
		for _, raw := range st.DNS {
			if ip := parseSafeUpstreamIPv4(raw); ip != "" {
				return ip
			}
		}
	}
	// Tier 2: OpenVPN server-pushed DNS (PUSH_REPLY via management socket).
	for _, st := range profiles {
		if pinnedProfile != "" && st.ID != pinnedProfile {
			continue
		}
		for _, raw := range st.PushedDNS {
			if ip := parseSafeUpstreamIPv4(raw); ip != "" {
				return ip
			}
		}
	}
	// In vpn_only mode, fail closed instead of falling back to a public resolver.
	if mode := strings.ToLower(strings.TrimSpace(dnsMode)); mode == "vpn_only" || mode == "vpn-only" {
		return ""
	}
	// Tier 3: Public VPN-routable fallback (avoid LAN /etc/resolv.conf resolvers like 192.168.1.1
	// that are unreachable over the VPN interface).
	return "9.9.9.9"
}

var (
	tailscaleCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")
	syntheticPoolPrefix  = netip.MustParsePrefix("198.18.0.0/15")
)

func parseSafeUpstreamIPv4(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !addr.Is4() {
		return ""
	}
	if addr.IsLoopback() || addr.IsUnspecified() || tailscaleCGNATPrefix.Contains(addr) || syntheticPoolPrefix.Contains(addr) {
		return ""
	}
	return addr.String()
}

func profileAdmittedForGateway(st multivpn.TunnelStatus) bool {
	return st.Enabled || st.State == multivpn.StateConnected
}

func (b *Bridge) effectiveRoutes() []string {
	seen := map[string]bool{}
	var out []string
	for _, st := range b.manager.List() {
		if b.opts.ProfileID != "" && st.ID != b.opts.ProfileID {
			continue
		}
		if !profileAdmittedForGateway(st) {
			continue
		}
		for _, r := range st.Routes {
			cleaned := strings.TrimSpace(r)
			if cleaned != "" && !seen[cleaned] {
				seen[cleaned] = true
				out = append(out, cleaned)
			}
		}
	}
	return out
}

func normalizeGatewaySuffix(raw string) string {
	d := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
	if d == "" || d == "ts.net" || strings.HasSuffix(d, ".ts.net") || !workvpn.ValidSuffix(d) {
		return ""
	}
	return d
}

// ServedDomains returns the deduplicated split-DNS suffixes currently admitted by
// the bridge. Disabled, disconnected profiles are excluded (even when explicitly
// listed in configured bridge domains) so gateway admission matches
// multivpn.Manager.Route ownership rules and never leaks disabled domains to a
// default VPN.
func (b *Bridge) ServedDomains() []string {
	profiles := b.manager.List()
	admittedDomains := map[string]bool{}
	disabledDomains := map[string]bool{}
	for _, st := range profiles {
		admitted := profileAdmittedForGateway(st)
		if !admitted {
			for _, raw := range st.Domains {
				if d := normalizeGatewaySuffix(raw); d != "" {
					disabledDomains[d] = true
				}
			}
			continue
		}
		if b.opts.ProfileID != "" && st.ID != b.opts.ProfileID {
			continue
		}
		for _, raw := range st.Domains {
			if d := normalizeGatewaySuffix(raw); d != "" {
				admittedDomains[d] = true
			}
		}
	}
	isDisabledOnly := func(d string) bool {
		bestDisabled := -1
		for ds := range disabledDomains {
			if d == ds || strings.HasSuffix(d, "."+ds) {
				if len(ds) > bestDisabled {
					bestDisabled = len(ds)
				}
			}
		}
		if bestDisabled < 0 {
			return false
		}
		bestAdmitted := -1
		for as := range admittedDomains {
			if d == as || strings.HasSuffix(d, "."+as) {
				if len(as) > bestAdmitted {
					bestAdmitted = len(as)
				}
			}
		}
		return bestAdmitted < bestDisabled
	}

	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		d := normalizeGatewaySuffix(raw)
		if d == "" {
			return
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	b.mu.RLock()
	configured := append([]string(nil), b.domains...)
	b.mu.RUnlock()
	for _, raw := range configured {
		d := normalizeGatewaySuffix(raw)
		if d == "" || isDisabledOnly(d) {
			continue
		}
		add(d)
	}
	for _, st := range profiles {
		if b.opts.ProfileID != "" && st.ID != b.opts.ProfileID {
			continue
		}
		if !profileAdmittedForGateway(st) {
			continue
		}
		for _, d := range st.Domains {
			add(d)
		}
	}
	return out
}

func (b *Bridge) effectiveDomains() []string {
	return b.ServedDomains()
}

// Status returns the current point-in-time gateway status.
func (b *Bridge) Status() Status {
	b.mu.RLock()
	ip := b.tailnetIP
	authURL := b.authURL
	lastErr := b.lastError
	running := b.running
	b.mu.RUnlock()
	placement := PlacementOff
	syntheticPrefix := ""
	if running {
		placement = LocalPlacementForOS()
		syntheticPrefix = b.opts.SyntheticPrefix
	}
	return Status{
		Enabled:         running,
		Placement:       placement,
		Hostname:        b.opts.Hostname,
		TailnetIP:       ip,
		AuthURL:         authURL,
		SyntheticPrefix: syntheticPrefix,
		ActiveProfile:   b.opts.ProfileID,
		IsolationMode:   netns.DetectIsolationMode(),
		SplitDNSDomains: b.ServedDomains(),
		LastError:       lastErr,
	}
}

// Run starts the host-namespace tsnet server, advertises the synthetic prefix, and
// serves DNS (:53) + synthetic TCP proxying through b.Dial until ctx ends.
func (b *Bridge) Run(ctx context.Context, ready func(netip.Addr)) error {
	stateDir, err := resolveStateDir(b.opts.StateDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	tsnetDir, err := b.effectiveTSNetDir()
	if err != nil {
		return err
	}
	synthetic, err := netip.ParsePrefix(b.opts.SyntheticPrefix)
	if err != nil {
		return err
	}
	cfg := b.gatewayConfig()
	if err := cfg.Validate(); err != nil {
		return err
	}
	node := &tsnet.Server{
		Hostname: b.opts.Hostname,
		Dir:      tsnetDir,
		AuthKey:  strings.TrimSpace(b.opts.AuthKey),
	}
	if err := node.Start(); err != nil {
		return err
	}
	pollCtx, stopPoll := context.WithCancel(ctx)
	defer func() {
		stopPoll()
		b.mu.Lock()
		b.running = false
		b.tailnetIP = ""
		b.authURL = ""
		b.mu.Unlock()
		_ = node.Close()
	}()

	gw := &Gateway{
		Config:        cfg,
		Node:          node,
		Advertise:     []netip.Prefix{synthetic},
		Dial:          b.dialForGateway,
		DialHost:      b.dialForHost,
		DialOwner:     b.dialForOwner,
		DialOwnerHost: b.dialForOwnerHost,
		Owner:         b.ownerForHost,
		Addresses:     filepath.Join(stateDir, "addresses.json"),
		Rules:         b.WorkVPNConfig,
	}
	b.mu.Lock()
	b.running = true
	b.lastError = ""
	b.mu.Unlock()

	go b.pollAuthURL(pollCtx, node)

	err = gw.Run(ctx, func(addr netip.Addr) {
		stopPoll()
		b.mu.Lock()
		b.tailnetIP = addr.String()
		b.authURL = ""
		b.lastError = ""
		b.mu.Unlock()
		if ready != nil {
			ready(addr)
		}
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		b.mu.Lock()
		b.lastError = err.Error()
		b.mu.Unlock()
	}
	return err
}

func (b *Bridge) pollAuthURL(ctx context.Context, node *tsnet.Server) {
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			lc, err := node.LocalClient()
			if err != nil {
				continue
			}
			st, err := lc.StatusWithoutPeers(ctx)
			if err != nil || st == nil {
				continue
			}
			if url := strings.TrimSpace(st.AuthURL); url != "" {
				b.mu.Lock()
				if b.tailnetIP == "" {
					b.authURL = url
				}
				b.mu.Unlock()
			}
		}
	}
}
