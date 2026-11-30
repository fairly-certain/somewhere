//go:build darwin || linux

package native

import (
	"context"
	"net"
	"os"
	"runtime"
	"testing"
	"time"
)

func loopbackName(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "darwin" {
		return "lo0"
	}
	return "lo"
}

func TestBoundDialerReachesAddressesOnItsInterface(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		if conn, err := listener.Accept(); err == nil {
			_ = conn.Close()
		}
	}()
	conn, err := BoundDialer(loopbackName(t))(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial through the bound interface: %v", err)
	}
	_ = conn.Close()
}

// A socket bound to an interface with no route to the destination must fail
// at once instead of leaving through the default route. This is XNU's scoped
// lookup; Linux sends a socket bound to lo out on loopback and waits instead.
func TestBoundDialerFailsClosedWithoutARouteOnItsInterface(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("IP_BOUND_IF scoped routing is macOS behaviour")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := BoundDialer(loopbackName(t))(ctx, "tcp", "192.0.2.1:443")
	if err == nil {
		_ = conn.Close()
		t.Fatal("a socket bound to loopback reached a non-loopback address")
	}
	if ctx.Err() != nil {
		t.Fatalf("the dial waited for the timeout instead of failing at once: %v", err)
	}
}

func TestBoundDialerFailsWhenTheTunnelIsMissing(t *testing.T) {
	_, err := BoundDialer("forge-missing0")(context.Background(), "tcp", "127.0.0.1:9")
	if err == nil || err.Error() != "work tunnel forge-missing0 is not available" {
		t.Fatalf("err = %v", err)
	}
}

// TestBoundDialerFollowsTheHelpersScopedRoutes needs a live tunnel from sw-vpn-helper
// with no peer that answers, named in SOMEWHERE_TEST_TUNNEL. The helper's scoped routes,
// including its scoped default, send every bound dial into the tunnel, where it waits
// for an answer that never comes instead of leaving through Wi-Fi.
func TestBoundDialerFollowsTheHelpersScopedRoutes(t *testing.T) {
	tunnel := os.Getenv("SOMEWHERE_TEST_TUNNEL")
	if tunnel == "" || runtime.GOOS != "darwin" {
		t.Skip("set SOMEWHERE_TEST_TUNNEL to a helper's utun on macOS")
	}
	dial := BoundDialer(tunnel)
	for _, address := range []string{"192.0.2.1:443", "198.51.100.1:443"} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := dial(ctx, "tcp", address)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("a peerless tunnel answered for %s", address)
		} else if ctx.Err() == nil {
			t.Fatalf("%s failed at once instead of entering the tunnel: %v", address, err)
		}
		cancel()
	}
}
