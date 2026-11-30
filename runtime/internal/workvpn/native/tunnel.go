package native

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
)

// Tunnel is the work tunnel's interface while it is connected. Dials through it fail
// while it is down, so work traffic never leaves through another network.
type Tunnel struct{ name atomic.Pointer[string] }

// Name is the connected tunnel's interface, or empty.
func (t *Tunnel) Name() string {
	if name := t.name.Load(); name != nil {
		return *name
	}
	return ""
}

func (t *Tunnel) set(name string) { t.name.Store(&name) }

// Dial opens a connection bound to the connected tunnel.
func (t *Tunnel) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	name := t.Name()
	if name == "" {
		return nil, errors.New("the work VPN is not connected")
	}
	return BoundDialer(name)(ctx, network, address)
}

// HelperEngine runs OpenVPN through the root helper for workvpn.Service, and keeps
// Tunnel on the utun the helper routes.
type HelperEngine struct {
	// Helper sends one command to the root helper.
	Helper func(ctx context.Context, command string) (helper.State, error)
	Tunnel *Tunnel
	// Log receives one line per helper action. It never sees a code.
	Log io.Writer
}

var (
	_ workvpn.Engine       = HelperEngine{}
	_ workvpn.Disconnector = HelperEngine{}
)

// Disconnected implements workvpn.Disconnector: clears the bound tunnel interface so
// queries while awaiting MFA or reconnecting fail immediately as not connected instead
// of probing a torn-down utun.
func (e HelperEngine) Disconnected() {
	if e.Tunnel != nil {
		e.Tunnel.set("")
	}
}

// Open implements workvpn.Engine. The helper stops OpenVPN once ctx ends.
func (e HelperEngine) Open(ctx context.Context) (net.Conn, <-chan struct{}, error) {
	state, err := e.Helper(ctx, helper.CommandStart)
	if err != nil {
		e.logf("start the work VPN: %v", err)
		return nil, nil, err
	}
	exited := make(chan struct{})
	stop := func() {
		e.Tunnel.set("")
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if _, err := e.Helper(stopCtx, helper.CommandStop); err != nil {
			e.logf("stop the work VPN: %v", err)
		}
		close(exited)
	}
	conn, err := dialManagement(ctx, state.Management)
	if err != nil {
		e.logf("%v", err)
		stop()
		return nil, nil, err
	}
	go func() { <-ctx.Done(); stop() }()
	return conn, exited, nil
}

// Connected implements workvpn.Engine: it routes the work prefixes through the tunnel.
func (e HelperEngine) Connected(ctx context.Context) error {
	routed, err := e.Helper(ctx, helper.CommandRoutes)
	if err != nil {
		e.logf("route the work prefixes: %v", err)
		return err
	}
	e.Tunnel.set(routed.Tunnel)
	e.logf("connected on %s; routed %s", routed.Tunnel, strings.Join(routed.Routes, ", "))
	return nil
}

func (e HelperEngine) logf(format string, args ...any) {
	if e.Log != nil {
		_, _ = fmt.Fprintf(e.Log, format+"\n", args...)
	}
}

// dialManagement waits up to ten seconds for OpenVPN to create its management socket.
func dialManagement(ctx context.Context, path string) (net.Conn, error) {
	if path == "" {
		return nil, errors.New("the helper reported no management socket; restart it from this build")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", path)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			return nil, fmt.Errorf("OpenVPN's management socket %s: %w", path, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
