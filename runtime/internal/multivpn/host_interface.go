package multivpn

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/netenv"
)

// HostInterfaceTunnel observes an existing OS network interface managed by an
// employer-locked GUI VPN client (such as GlobalProtect, Zscaler, Cloudflare WARP,
// or Cisco Secure Client) and binds outbound dials to that interface without
// touching the client's tunnel lifecycle.
type HostInterfaceTunnel struct {
	mu      sync.RWMutex
	profile ProfileConfig
	iface   string
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
	closed  bool
	updated time.Time
}

// StartHostInterface attaches to an existing OS network interface named in
// profile.Target (for example "utun4" or "tun0"). The interface must already
// exist and be up; Forge never starts, stops, or reconfigures it.
func StartHostInterface(_ context.Context, profile ProfileConfig) (Tunnel, error) {
	ifaceName := strings.TrimSpace(profile.Target)
	if ifaceName == "" {
		return nil, fmt.Errorf("vpn %q: host-interface driver requires target set to an interface name (e.g. utun4)", profile.ID)
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("vpn %q: interface %q not found: %w", profile.ID, ifaceName, err)
	}
	if iface.Flags&net.FlagUp == 0 {
		return nil, fmt.Errorf("vpn %q: interface %q is down", profile.ID, ifaceName)
	}
	return &HostInterfaceTunnel{
		profile: profile,
		iface:   iface.Name,
		dial:    netenv.BoundDialer(iface.Name),
		updated: time.Now().UTC(),
	}, nil
}

// DialContext dials network/address strictly bound to the observed host interface.
func (h *HostInterfaceTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	h.mu.RLock()
	closed := h.closed
	h.mu.RUnlock()
	if closed {
		return nil, fmt.Errorf("vpn %q: host-interface tunnel is closed", h.profile.ID)
	}
	return h.dial(ctx, network, address)
}

// LookupHost resolves host via the profile's DNS servers bound to the observed
// interface, or falls back to the system resolver when no DNS servers are set.
func (h *HostInterfaceTunnel) LookupHost(ctx context.Context, host string) ([]string, error) {
	h.mu.RLock()
	closed := h.closed
	h.mu.RUnlock()
	if closed {
		return nil, fmt.Errorf("vpn %q: host-interface tunnel is closed", h.profile.ID)
	}
	if len(h.profile.DNS) == 0 {
		return net.DefaultResolver.LookupHost(ctx, host)
	}
	dnsServer := strings.TrimSpace(h.profile.DNS[0])
	if !strings.Contains(dnsServer, ":") {
		dnsServer = net.JoinHostPort(dnsServer, "53")
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return h.dial(ctx, network, dnsServer)
		},
	}
	return resolver.LookupHost(ctx, host)
}

// Status inspects the live OS interface state and its current IP addresses.
func (h *HostInterfaceTunnel) Status() TunnelStatus {
	h.mu.RLock()
	closed := h.closed
	updated := h.updated
	h.mu.RUnlock()

	st := TunnelStatus{
		ID:              h.profile.ID,
		Driver:          DriverHostInterface,
		State:           StateConnected,
		Endpoint:        h.iface,
		Domains:         h.profile.Domains,
		Routes:          h.profile.Routes,
		SyntheticPrefix: h.profile.SyntheticPrefix,
		UpdatedAt:       updated,
	}
	if closed {
		st.State = StateDisconnected
		return st
	}
	iface, err := net.InterfaceByName(h.iface)
	if err != nil {
		st.State = StateFailed
		st.Problem = fmt.Sprintf("interface %s unavailable: %v", h.iface, err)
		return st
	}
	if iface.Flags&net.FlagUp == 0 {
		st.State = StateDisconnected
		st.Problem = fmt.Sprintf("interface %s is down", h.iface)
		return st
	}
	if addrs, err := iface.Addrs(); err == nil {
		for _, a := range addrs {
			st.Addresses = append(st.Addresses, a.String())
		}
	}
	return st
}

// Close detaches Forge from the observed interface without modifying the interface itself.
func (h *HostInterfaceTunnel) Close() error {
	h.mu.Lock()
	h.closed = true
	h.updated = time.Now().UTC()
	h.mu.Unlock()
	return nil
}
