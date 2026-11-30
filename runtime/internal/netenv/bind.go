package netenv

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"time"
)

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
		dialer := net.Dialer{Timeout: 10 * time.Second, Control: func(_, _ string, raw syscall.RawConn) error {
			return bindInterface(raw, iface)
		}}
		return dialer.DialContext(ctx, network, address)
	}
}
