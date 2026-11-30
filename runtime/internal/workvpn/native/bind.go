package native

import (
	"context"
	"net"

	"github.com/fairly-certain/somewhere/runtime/internal/netenv"
)

// BoundDialer returns a dialer whose sockets can leave only through the named
// interface, normally the work tunnel. The index is looked up on every dial,
// because a tunnel's unit number changes when it reconnects. Without the
// interface, or without a route through it, the dial fails instead of leaving
// through another network.
func BoundDialer(name string) func(ctx context.Context, network, address string) (net.Conn, error) {
	return netenv.BoundDialer(name)
}
