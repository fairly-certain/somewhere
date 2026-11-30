package multivpn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// OpenConnectTunnel dials through an isolated rootless OpenConnect userspace
// SOCKS5 proxy (for example `openconnect --protocol=<proto> --script-tun
// --script="ocproxy -D <addr>"`), supporting Cisco AnyConnect, GlobalProtect,
// Juniper, Pulse, and Fortinet without touching host routes.
type OpenConnectTunnel struct {
	mu        sync.RWMutex
	profile   ProfileConfig
	socksAddr string
	status    TunnelStatus
	closed    bool
}

// StartOpenConnect validates profile.Target (the local SOCKS5 proxy address or
// upstream server when paired with a SOCKS forwarder) and returns an isolated dialer.
func StartOpenConnect(_ context.Context, profile ProfileConfig) (Tunnel, error) {
	socksAddr := profile.SocksListen
	if socksAddr == "" {
		socksAddr = profile.Target
	}
	if socksAddr == "" {
		return nil, fmt.Errorf("vpn %q: openconnect driver requires target or socks_listen address", profile.ID)
	}
	if _, _, err := net.SplitHostPort(socksAddr); err != nil {
		return nil, fmt.Errorf("vpn %q: invalid openconnect socks endpoint %q: %w", profile.ID, socksAddr, err)
	}
	return &OpenConnectTunnel{
		profile:   profile,
		socksAddr: socksAddr,
		status: TunnelStatus{
			ID:              profile.ID,
			Driver:          DriverOpenConnect,
			State:           StateConnected,
			Endpoint:        socksAddr,
			Domains:         append([]string(nil), profile.Domains...),
			Routes:          append([]string(nil), profile.Routes...),
			SyntheticPrefix: profile.SyntheticPrefix,
			SocksAddr:       socksAddr,
			UpdatedAt:       time.Now().UTC(),
		},
	}, nil
}

// DialContext opens a TCP connection through the OpenConnect SOCKS5 proxy.
func (o *OpenConnectTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	o.mu.RLock()
	closed := o.closed
	proxyAddr := o.socksAddr
	o.mu.RUnlock()
	if closed {
		return nil, fmt.Errorf("vpn %q is closed", o.profile.ID)
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("vpn %q: openconnect SOCKS5 supports TCP only, not %q", o.profile.ID, network)
	}
	return dialViaSOCKS5(ctx, proxyAddr, address)
}

// LookupHost returns the literal IP if host is an IP; hostnames are resolved remotely by SOCKS5.
func (o *OpenConnectTunnel) LookupHost(_ context.Context, host string) ([]string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []string{ip.String()}, nil
	}
	return []string{host}, nil
}

// Status reports the tunnel status.
func (o *OpenConnectTunnel) Status() TunnelStatus {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.status
}

// Close marks the tunnel disconnected.
func (o *OpenConnectTunnel) Close() error {
	o.mu.Lock()
	o.closed = true
	o.status.State = StateDisconnected
	o.status.UpdatedAt = time.Now().UTC()
	o.mu.Unlock()
	return nil
}

// dialViaSOCKS5 performs an RFC 1928 no-auth CONNECT handshake to target through proxyAddr.
func dialViaSOCKS5(ctx context.Context, proxyAddr, target string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth).
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if greet[0] != 0x05 || greet[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 auth rejected: %x", greet)
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			a4 := ip.As4()
			req = append(req, 0x01)
			req = append(req, a4[:]...)
		} else {
			a16 := ip.As16()
			req = append(req, 0x04)
			req = append(req, a16[:]...)
		}
	} else {
		if len(host) > 255 {
			_ = conn.Close()
			return nil, errors.New("socks5 hostname exceeds 255 bytes")
		}
		hostLen := uint8(len(host)) //nolint:gosec // bounds-checked <= 255 above
		req = append(req, 0x03, hostLen)
		req = append(req, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect failed with code 0x%02x", hdr[1])
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var n [1]byte
		if _, err := io.ReadFull(conn, n[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		skip = int(n[0]) + 2
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 unknown ATYP 0x%02x", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
