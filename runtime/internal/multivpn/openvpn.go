package multivpn

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

// OpenVPNTunnel bridges an existing per-instance OpenVPN native gateway control
// socket (and optional local SOCKS5/HTTP forwarder) into the Multi-VPN router.
type OpenVPNTunnel struct {
	mu      sync.RWMutex
	profile ProfileConfig
	status  TunnelStatus
	closed  bool
}

// StartOpenVPN constructs a bridge to an OpenVPN gateway profile.
func StartOpenVPN(ctx context.Context, profile ProfileConfig) (Tunnel, error) {
	st := TunnelStatus{
		ID:              profile.ID,
		Driver:          DriverOpenVPN,
		State:           StateDisconnected,
		Endpoint:        profile.ControlSocket,
		Domains:         append([]string(nil), profile.Domains...),
		Routes:          append([]string(nil), profile.Routes...),
		SyntheticPrefix: profile.SyntheticPrefix,
		SocksAddr:       profile.SocksListen,
		UpdatedAt:       time.Now().UTC(),
	}
	if profile.ControlSocket != "" {
		if ok, detail := probeOpenVPNSocket(ctx, profile.ControlSocket); ok {
			st.State = StateConnected
		} else {
			st.Problem = detail
		}
	} else if profile.SocksListen != "" {
		st.State = StateConnected
		st.Endpoint = profile.SocksListen
	}
	return &OpenVPNTunnel{
		profile: profile,
		status:  st,
	}, nil
}

func probeOpenVPNSocket(ctx context.Context, socketPath string) (bool, string) {
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, "unix", socketPath)
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/health", http.NoBody)
	if err != nil {
		return false, err.Error()
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("health status %d", resp.StatusCode)
	}
	var payload map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&payload)
	return true, ""
}

// DialContext forwards TCP connections through profile.SocksListen when configured.
func (o *OpenVPNTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	o.mu.RLock()
	closed := o.closed
	socksAddr := o.profile.SocksListen
	o.mu.RUnlock()
	if closed {
		return nil, fmt.Errorf("vpn %q is closed", o.profile.ID)
	}
	if socksAddr == "" {
		return nil, fmt.Errorf("vpn %q: openvpn profile has no local socks_listen forwarder configured", o.profile.ID)
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("vpn %q: openvpn forwarder supports TCP only, not %q", o.profile.ID, network)
	}
	return dialViaSOCKS5(ctx, socksAddr, address)
}

// LookupHost returns the host string for remote resolution.
func (o *OpenVPNTunnel) LookupHost(_ context.Context, host string) ([]string, error) {
	return []string{host}, nil
}

// Status returns the OpenVPN profile's current snapshot.
func (o *OpenVPNTunnel) Status() TunnelStatus {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.status
}

// Close marks the OpenVPN bridge closed.
func (o *OpenVPNTunnel) Close() error {
	o.mu.Lock()
	o.closed = true
	o.status.State = StateDisconnected
	o.status.UpdatedAt = time.Now().UTC()
	o.mu.Unlock()
	return nil
}
