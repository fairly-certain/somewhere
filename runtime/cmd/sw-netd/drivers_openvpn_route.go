package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/fairly-certain/somewhere-net/pkg/driver"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const darwinRouteBinary = "/sbin/route"

type darwinIfScopeKey struct {
	iface  string
	isIPv6 bool
}

type darwinIfScopeRouteManager struct {
	mu     sync.Mutex
	cached map[darwinIfScopeKey]struct{}
	goos   string
	euidFn func() int
	runCmd func(ctx context.Context, name string, args ...string) ([]byte, error)
}

var defaultDarwinIfScopeRoutes = newDarwinIfScopeRouteManager(
	runtime.GOOS,
	os.Geteuid,
	func(ctx context.Context, name string, args ...string) ([]byte, error) {
		res, err := runner.ExecRunner{}.Run(ctx, runner.Command{Name: name, Args: args})
		combined := append(append([]byte(nil), res.Stdout...), res.Stderr...)
		return combined, err
	},
)

func newDarwinIfScopeRouteManager(
	goos string,
	euidFn func() int,
	runCmd func(ctx context.Context, name string, args ...string) ([]byte, error),
) *darwinIfScopeRouteManager {
	return &darwinIfScopeRouteManager{
		cached: make(map[darwinIfScopeKey]struct{}),
		goos:   goos,
		euidFn: euidFn,
		runCmd: runCmd,
	}
}

// ensure installs an interface-scoped default route (`-ifscope <iface>`) on macOS
// when running as root under `route-nopull`, so IP_BOUND_IF/IPV6_BOUND_IF sockets
// have a route through the tunnel without affecting unscoped host traffic.
func (m *darwinIfScopeRouteManager) ensure(ctx context.Context, ifaceName string, isIPv6 bool) error {
	if m == nil || m.goos != "darwin" || m.euidFn == nil || m.euidFn() != 0 {
		return nil
	}
	iface := strings.TrimSpace(ifaceName)
	if iface == "" || strings.HasPrefix(iface, "-") {
		return driver.NewError(
			driver.ReasonTunnelDown,
			fmt.Sprintf("invalid darwin tunnel interface %q", ifaceName),
			"reconnect the OpenVPN profile",
		)
	}

	key := darwinIfScopeKey{iface: iface, isIPv6: isIPv6}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.cached[key]; ok {
		return nil
	}

	var args []string
	if isIPv6 {
		args = []string{"-n", "add", "-inet6", "::/0", "-interface", iface, "-ifscope", iface}
	} else {
		args = []string{"-n", "add", "-net", "0.0.0.0/0", "-interface", iface, "-ifscope", iface}
	}

	out, err := m.runCmd(ctx, darwinRouteBinary, args...)
	if err != nil {
		combined := strings.ToLower(strings.TrimSpace(string(out) + " " + err.Error()))
		if !strings.Contains(combined, "file exists") {
			return driver.NewError(
				driver.ReasonTunnelDown,
				fmt.Sprintf("install darwin -ifscope route on %s: %v (%s)", iface, err, strings.TrimSpace(string(out))),
				"verify privileged helper permissions and reconnect the OpenVPN profile",
			)
		}
	}

	if m.cached == nil {
		m.cached = make(map[darwinIfScopeKey]struct{})
	}
	m.cached[key] = struct{}{}
	return nil
}
