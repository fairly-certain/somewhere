// Package tsgateway provides the optional, anywhere-deployable Tailscale Split-Tunnel
// Gateway on top of multivpn.Manager and workvpn/native.Gateway. Any host (Linux via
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
	"runtime"
	"strings"
	"sync"
	"time"

	"tailscale.com/tsnet"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/native"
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

// Bridge plugs a multivpn.Manager into native.Gateway so any active VPN profile
// (OpenVPN in Linux netns, WireGuard/gVisor, OpenConnect, etc.) can be shared
// cleanly as a split-tunnel gateway over Tailscale without duplicating DNS/proxy code.
type Bridge struct {
	manager     *multivpn.Manager
	opts        Options
	explicitDNS string

	mu        sync.RWMutex
	domains   []string
	tailnetIP string
	authURL   string
	lastError string
	running   bool
}

// NewBridge creates a Tailscale Split-Tunnel Gateway bridge over manager.
func NewBridge(manager *multivpn.Manager, opts Options) (*Bridge, error) {
	if manager == nil {
		return nil, errors.New("tsgateway: multivpn manager is required")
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
	explicitDNS := strings.TrimSpace(opts.DNSUpstream)
	if explicitDNS != "" {
		if _, err := netip.ParseAddr(explicitDNS); err != nil {
			return nil, fmt.Errorf("tsgateway: invalid dns upstream %q: %w", opts.DNSUpstream, err)
		}
	} else {
		opts.DNSUpstream = "9.9.9.9"
	}
	if strings.TrimSpace(opts.DNSMode) == "" {
		opts.DNSMode = "auto"
	}
	return &Bridge{
		manager:     manager,
		opts:        opts,
		explicitDNS: explicitDNS,
		domains:     append([]string(nil), opts.Domains...),
	}, nil
}

// SetDomains updates the configured Split-DNS domain list on a live bridge.
func (b *Bridge) SetDomains(domains []string) {
	b.mu.Lock()
	b.domains = append([]string(nil), domains...)
	b.mu.Unlock()
}

// Dial routes upstream DNS/TCP traffic through either the pinned VPN profile or
// multivpn.Manager's domain/CIDR router.
func (b *Bridge) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if id := strings.TrimSpace(b.opts.ProfileID); id != "" {
		return b.manager.DialVia(ctx, id, network, address)
	}
	return b.manager.DialContext(ctx, network, address)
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
	return workvpn.Config{
		Username:        "sw-vpnd",
		Routes:          routes,
		DNSServer:       dnsUpstream,
		DNSDomains:      dnsDomains,
		DirectDNSServer: directDNS,
		SyntheticPrefix: b.opts.SyntheticPrefix,
		ProxyDomains:    domains,
	}
}

func (b *Bridge) effectiveDNSUpstream() string {
	return selectTieredDNSUpstream(
		b.explicitDNS,
		b.manager.List(),
		b.opts.ProfileID,
	)
}

func selectTieredDNSUpstream(
	explicitDNS string,
	profiles []multivpn.TunnelStatus,
	pinnedProfile string,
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

func (b *Bridge) effectiveRoutes() []string {
	seen := map[string]bool{}
	var out []string
	for _, st := range b.manager.List() {
		if b.opts.ProfileID != "" && st.ID != b.opts.ProfileID {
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

func (b *Bridge) effectiveDomains() []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		d := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if d == "" || d == "ts.net" || strings.HasSuffix(d, ".ts.net") || !workvpn.ValidSuffix(d) {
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
	for _, d := range configured {
		add(d)
	}
	for _, st := range b.manager.List() {
		if b.opts.ProfileID != "" && st.ID != b.opts.ProfileID {
			continue
		}
		for _, d := range st.Domains {
			add(d)
		}
	}
	return out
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
	if running {
		placement = LocalPlacementForOS()
	}
	return Status{
		Enabled:         running,
		Placement:       placement,
		Hostname:        b.opts.Hostname,
		TailnetIP:       ip,
		AuthURL:         authURL,
		SyntheticPrefix: b.opts.SyntheticPrefix,
		ActiveProfile:   b.opts.ProfileID,
		IsolationMode:   netns.DetectIsolationMode(),
		SplitDNSDomains: b.effectiveDomains(),
		LastError:       lastErr,
	}
}

// Run starts the host-namespace tsnet server, advertises the synthetic prefix, and
// serves DNS (:53) + synthetic TCP proxying through b.Dial until ctx ends.
func (b *Bridge) Run(ctx context.Context, ready func(netip.Addr)) error {
	stateDir := strings.TrimSpace(b.opts.StateDir)
	if stateDir == "" {
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			if u, uErr := user.Current(); uErr == nil && strings.TrimSpace(u.HomeDir) != "" {
				home = u.HomeDir
			} else {
				return err
			}
		}
		stateDir = filepath.Join(home, ".local", "state", "somewhere", "vpns", "tsgateway")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	synthetic, err := netip.ParsePrefix(b.opts.SyntheticPrefix)
	if err != nil {
		return err
	}
	cfg := b.WorkVPNConfig()
	if err := cfg.Validate(); err != nil {
		return err
	}
	node := &tsnet.Server{
		Hostname: b.opts.Hostname,
		Dir:      filepath.Join(stateDir, "tsnet"),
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

	gw := &native.Gateway{
		Config:    cfg,
		Node:      node,
		Advertise: []netip.Prefix{synthetic},
		Dial:      b.Dial,
		Addresses: filepath.Join(stateDir, "addresses.json"),
		Rules:     b.WorkVPNConfig,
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
