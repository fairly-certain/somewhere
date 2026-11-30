package multivpn

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"time"

	"tailscale.com/tsnet"
)

// TailscaleTunnel runs an isolated userspace tsnet.Server for one VPN profile,
// allowing multiple Tailnets to run simultaneously alongside WireGuard/OpenVPN.
type TailscaleTunnel struct {
	mu      sync.RWMutex
	profile ProfileConfig
	server  *tsnet.Server
	status  TunnelStatus
	closed  bool
}

// StartTailscale brings up an isolated tsnet node in profile.StateDir.
func StartTailscale(ctx context.Context, profile ProfileConfig) (Tunnel, error) {
	hostname := profile.Target
	if hostname == "" {
		hostname = "forge-vpn-" + profile.ID
	}
	dir := profile.StateDir
	if dir != "" {
		dir = filepath.Join(dir, "tsnet")
	}
	srv := &tsnet.Server{
		Dir:      dir,
		Hostname: hostname,
		AuthKey:  profile.AuthKey,
		Logf:     func(string, ...any) {},
	}
	st, err := srv.Up(ctx)
	if err != nil {
		_ = srv.Close()
		return nil, fmt.Errorf("vpn %q: tsnet up: %w", profile.ID, err)
	}
	addrs := make([]string, 0, len(st.TailscaleIPs))
	for _, ip := range st.TailscaleIPs {
		addrs = append(addrs, ip.String())
	}
	return &TailscaleTunnel{
		profile: profile,
		server:  srv,
		status: TunnelStatus{
			ID:              profile.ID,
			Driver:          DriverTailscale,
			State:           StateConnected,
			Endpoint:        hostname,
			Addresses:       addrs,
			Domains:         append([]string(nil), profile.Domains...),
			Routes:          append([]string(nil), profile.Routes...),
			SyntheticPrefix: profile.SyntheticPrefix,
			UpdatedAt:       time.Now().UTC(),
		},
	}, nil
}

// DialContext dials through this profile's isolated tsnet stack.
func (t *TailscaleTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	t.mu.RLock()
	closed := t.closed
	srv := t.server
	t.mu.RUnlock()
	if closed {
		return nil, fmt.Errorf("vpn %q is closed", t.profile.ID)
	}
	return srv.Dial(ctx, network, address)
}

// LookupHost resolves a host via standard resolution when tsnet handles hostnames on Dial.
func (t *TailscaleTunnel) LookupHost(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

// Status returns the current Tailscale tunnel status.
func (t *TailscaleTunnel) Status() TunnelStatus {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.status
}

// Close shuts down the isolated tsnet server.
func (t *TailscaleTunnel) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.status.State = StateDisconnected
	t.status.UpdatedAt = time.Now().UTC()
	srv := t.server
	t.mu.Unlock()
	return srv.Close()
}
