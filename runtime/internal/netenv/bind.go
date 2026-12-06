package netenv

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// isIPv6Socket reports whether a dialed socket uses IPv6, based on the resolved
// network passed to net.Dialer.Control (e.g. "tcp6", "udp6") or an IPv6 literal
// destination address when an unqualified network ("tcp", "udp") is supplied.
func isIPv6Socket(network, address string) bool {
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(network)), "6") {
		return true
	}
	host := strings.TrimSpace(address)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Is6() && !addr.Is4In6()
	}
	return false
}

// BoundDialer returns a dialer whose sockets can leave only through the named
// network interface. The index is looked up on every dial, because a tunnel's
// unit number changes when it reconnects. Without the interface, or without a
// route through it, the dial fails instead of leaving through another network.
func BoundDialer(name string) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return nil, fmt.Errorf("work tunnel %s is not available", name) //nolint:gocritic // debt(cause): preserves stable work-tunnel unavailability message
		}
		dialer := net.Dialer{Timeout: 10 * time.Second, Control: func(ctrlNet, ctrlAddr string, raw syscall.RawConn) error {
			return bindInterface(ctrlNet, ctrlAddr, raw, iface)
		}}
		return dialer.DialContext(ctx, network, address)
	}
}
