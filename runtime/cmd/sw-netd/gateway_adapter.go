package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/dnsmux"
	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/router"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/tsgateway"
)

const (
	metaKeyCompatRoutingMode   = "compat_routing_mode"
	metaKeyCompatEnabled       = "compat_enabled"
	metaKeyCompatPriority      = "compat_priority"
	metaKeyCompatDefault       = "compat_default"
	metaKeyCompatSocksListen   = "compat_socks_listen"
	metaKeyCompatHTTPListen    = "compat_http_listen"
	metaKeyCompatGatewayRoutes = "compat_gateway_routes"
	metaKeyCompatFromVPNsYAML  = "compat_from_vpns_yaml"
)

var fallbackPublicDNSAddr = netip.MustParseAddr("9.9.9.9")

// routerTunnelAdapter adapts *router.Router to tsgateway.HostTunnelRouter so the
// optional Tailscale Split-Tunnel Gateway runs seamlessly inside sw-netd.
type routerTunnelAdapter struct {
	router *router.Router

	mu          sync.RWMutex
	explicitDNS netip.Addr
}

var (
	_ tsgateway.TunnelRouter     = (*routerTunnelAdapter)(nil)
	_ tsgateway.HostTunnelRouter = (*routerTunnelAdapter)(nil)
)

func newRouterTunnelAdapter(r *router.Router) *routerTunnelAdapter {
	return &routerTunnelAdapter{router: r}
}

func (a *routerTunnelAdapter) SetExplicitDNSUpstream(raw string) {
	var parsed netip.Addr
	if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
		parsed = ip.Unmap()
	}
	a.mu.Lock()
	a.explicitDNS = parsed
	a.mu.Unlock()
}

func (a *routerTunnelAdapter) List() []multivpn.TunnelStatus {
	profiles := a.router.ListProfiles()
	defaultID := pickDefaultProfileID(profiles)
	now := time.Now()
	out := make([]multivpn.TunnelStatus, 0, len(profiles))
	for _, p := range profiles {
		st, _ := a.router.ProfileState(p.ID)
		dnsAddrs := make([]string, 0, len(p.DNSServers))
		staticDNS := make(map[netip.Addr]struct{}, len(p.DNSServers))
		for _, addr := range p.DNSServers {
			u := addr.Unmap()
			staticDNS[u] = struct{}{}
			dnsAddrs = append(dnsAddrs, u.String())
		}
		var pushedDNS []string
		for _, addr := range a.router.ProfileDNSServers(p.ID) {
			u := addr.Unmap()
			if _, dup := staticDNS[u]; dup {
				continue
			}
			pushedDNS = append(pushedDNS, u.String())
		}
		drv := multivpn.DriverKind(p.Driver)
		if p.Driver == "hostiface" {
			drv = multivpn.DriverHostInterface
		}
		out = append(out, multivpn.TunnelStatus{
			ID:          p.ID,
			Driver:      drv,
			State:       mapDriverStateToMultiVPN(st),
			Enabled:     configBool(p.Config, metaKeyCompatEnabled, true),
			Default:     p.ID == defaultID,
			RoutingMode: configString(p.Config, metaKeyCompatRoutingMode),
			Endpoint:    p.Endpoint,
			Domains:     append([]string(nil), p.Domains...),
			Routes:      filterGatewayRoutes(p),
			DNS:         dnsAddrs,
			PushedDNS:   pushedDNS,
			SocksAddr:   configString(p.Config, metaKeyCompatSocksListen),
			HTTPAddr:    configString(p.Config, metaKeyCompatHTTPListen),
			MFAMode:     configString(p.Config, "mfa_mode"),
			UpdatedAt:   now,
		})
	}
	return out
}

func (a *routerTunnelAdapter) Route(hostOrIP string) (string, multivpn.Tunnel, error) {
	cleaned := strings.ToLower(strings.Trim(strings.TrimSpace(hostOrIP), "."))
	profiles := a.router.ListProfiles()
	defaultID := pickDefaultProfileID(profiles)

	var (
		owner      *driver.ProfileMeta
		ownerState driver.SessionState
	)
	if ip, err := netip.ParseAddr(cleaned); err == nil {
		ip = ip.Unmap()
		bestBits := -1
		for i := range profiles {
			p := &profiles[i]
			st, _ := a.router.ProfileState(p.ID)
			if !profileAdmitted(p.Config, st) {
				continue
			}
			for _, pfx := range p.Routes {
				if pfx.Contains(ip) && (pfx.Bits() > bestBits || (pfx.Bits() == bestBits && betterProfile(p, owner))) {
					bestBits = pfx.Bits()
					owner = p
					ownerState = st
				}
			}
		}
	} else if cleaned != "" {
		bestLen := -1
		for i := range profiles {
			p := &profiles[i]
			st, _ := a.router.ProfileState(p.ID)
			if !profileAdmitted(p.Config, st) {
				continue
			}
			for _, raw := range p.Domains {
				suffix := normalizeDomainSuffix(raw)
				if suffix == "" {
					continue
				}
				if domainSuffixMatch(cleaned, suffix) && (len(suffix) > bestLen || (len(suffix) == bestLen && betterProfile(p, owner))) {
					bestLen = len(suffix)
					owner = p
					ownerState = st
				}
			}
		}
	}

	if owner != nil {
		if ownerState == driver.StateConnected {
			return owner.ID, nil, nil
		}
		return "", nil, fmt.Errorf("%w: %q is owned by %q (state=%s)", multivpn.ErrProfileUnavailable, hostOrIP, owner.ID, ownerState)
	}

	if defaultID != "" {
		if defMeta, ok := a.router.GetProfile(defaultID); ok {
			if st, _ := a.router.ProfileState(defaultID); st == driver.StateConnected && configBool(defMeta.Config, metaKeyCompatEnabled, true) {
				return defaultID, nil, nil
			}
		}
	}
	return "", nil, fmt.Errorf("%w for %q", multivpn.ErrNoRoute, hostOrIP)
}

func (a *routerTunnelAdapter) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	profileID, _, err := a.Route(host)
	if err != nil {
		return nil, err
	}
	return a.DialVia(ctx, profileID, network, address)
}

func (a *routerTunnelAdapter) DialVia(ctx context.Context, profileID, network, address string) (net.Conn, error) {
	targetHost, portNum, err := parseDialTarget(address)
	if err != nil {
		return nil, err
	}
	req := router.DialRequest{
		Host:      targetHost,
		Port:      portNum,
		ProfileID: profileID,
	}
	if portNum == 53 {
		if ip, parseErr := netip.ParseAddr(targetHost); parseErr == nil {
			ip = ip.Unmap()
			if a.isAllowedDNSUpstream(profileID, ip) {
				req.AllowDiagnosticAddrs = []netip.Addr{ip}
				req.AllowCIDRs = []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}
			}
		}
	}
	return a.dialRequest(ctx, network, address, req)
}

// DialHostVia dials a resolved destination address on behalf of an admitted hostname,
// enforcing profile AllowHosts before authorizing the resolved IP through Router.
func (a *routerTunnelAdapter) DialHostVia(ctx context.Context, profileID, host, network, address string) (net.Conn, error) {
	targetHost, portNum, err := parseDialTarget(address)
	if err != nil {
		return nil, err
	}
	meta, ok := a.router.GetProfile(profileID)
	if !ok {
		return nil, driver.NewError(driver.ReasonNotFound, fmt.Sprintf("profile %q not found", profileID), "")
	}

	qname := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if len(meta.AllowHosts) > 0 {
		if !matchesAnyAllowHost(qname, meta.AllowHosts) {
			return nil, driver.NewError(
				driver.ReasonPolicyDenied,
				fmt.Sprintf("hostname %q is not permitted by allow_hosts on profile %q", qname, profileID),
				"update profile allow_hosts to permit this hostname",
			)
		}
	}

	req := router.DialRequest{
		Host:      targetHost,
		Port:      portNum,
		ProfileID: profileID,
	}
	if len(meta.AllowHosts) > 0 {
		req.AllowHosts = append([]string(nil), meta.AllowHosts...)
		if ip, parseErr := netip.ParseAddr(targetHost); parseErr == nil {
			ip = ip.Unmap()
			req.AllowCIDRs = []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}
		}
	}
	return a.dialRequest(ctx, network, address, req)
}

func (a *routerTunnelAdapter) dialRequest(ctx context.Context, network, address string, req router.DialRequest) (net.Conn, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "udp", "udp4", "udp6":
		dg, err := a.router.AuthorizeAndDialUDP(ctx, req)
		if err != nil {
			if req.Port == 53 && isDriverUnsupported(err) {
				tcpConn, tcpErr := a.router.AuthorizeAndDialTCP(ctx, req)
				if tcpErr != nil {
					return nil, tcpErr
				}
				return &rfc1035TCPDNSConn{Conn: tcpConn}, nil
			}
			return nil, err
		}
		return &datagramNetConn{dg: dg, remote: address}, nil
	case "tcp", "tcp4", "tcp6", "":
		return a.router.AuthorizeAndDialTCP(ctx, req)
	default:
		return nil, fmt.Errorf("unsupported dial network %q", network)
	}
}

func (a *routerTunnelAdapter) isAllowedDNSUpstream(profileID string, ip netip.Addr) bool {
	if ip == fallbackPublicDNSAddr {
		return true
	}
	a.mu.RLock()
	explicit := a.explicitDNS
	a.mu.RUnlock()
	if explicit.IsValid() && ip == explicit {
		return true
	}
	if meta, ok := a.router.GetProfile(profileID); ok {
		for _, srv := range meta.DNSServers {
			if srv.Unmap() == ip {
				return true
			}
		}
	}
	for _, srv := range a.router.ProfileDNSServers(profileID) {
		if srv.Unmap() == ip {
			return true
		}
	}
	return false
}

func parseDialTarget(address string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, err
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return "", 0, fmt.Errorf("invalid port in %q", address)
	}
	return strings.Trim(host, "[]"), uint16(portNum), nil
}

func isDriverUnsupported(err error) bool {
	var ne *driver.NetError
	return errors.As(err, &ne) && ne != nil && ne.Code == driver.ReasonDriverUnsupported
}

func matchesAnyAllowHost(qname string, patterns []string) bool {
	if qname == "" {
		return false
	}
	for _, raw := range patterns {
		pat := strings.TrimSpace(raw)
		if pat == "" {
			continue
		}
		if pat == "*" {
			return true
		}
		if ok, err := dnsmux.MatchHostPattern(pat, qname); err == nil && ok {
			return true
		}
	}
	return false
}
