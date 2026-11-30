package native

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// tailnetAddresses is Tailscale's address range, which marks the computer's own client.
var tailnetAddresses = netip.MustParsePrefix("100.64.0.0/10")

// Conflicts reports other tunnels in the main routing table that can break the work
// VPN: a Tailscale exit node or full-tunnel VPN carries OpenVPN's own connection, and
// another VPN on the work prefixes is probably a second session for the same identity.
// The gateway's own scoped routes are not in the main table, and Tailscale's routes to
// another work gateway are expected while both placements run. macOS only.
func Conflicts(ctx context.Context, run runner.Runner, workRoutes []string, own string) []string {
	if runtime.GOOS != "darwin" {
		return nil
	}
	var problems []string
	if iface := routeInterface(ctx, run, "default"); foreignTunnel(iface, own) {
		if tailscale(iface) {
			problems = append(problems, "a Tailscale exit node carries this computer's traffic, including the work VPN's own connection; turn it off")
		} else {
			problems = append(problems, fmt.Sprintf("another VPN on %s carries all of this computer's traffic, including the work VPN's own connection", iface))
		}
	}
	others := map[string][]string{}
	for _, route := range workRoutes {
		prefix, err := netip.ParsePrefix(route)
		if err != nil {
			continue
		}
		if iface := routeInterface(ctx, run, prefix.Addr().String()); foreignTunnel(iface, own) && !tailscale(iface) {
			others[iface] = append(others[iface], route)
		}
	}
	for iface, routes := range others {
		problems = append(problems, fmt.Sprintf("another VPN on %s routes work addresses %s; disconnect it, since it may hold the same work VPN session", iface, strings.Join(routes, ", ")))
	}
	return problems
}

// routeInterface is the interface the main table uses for destination, or empty.
func routeInterface(ctx context.Context, run runner.Runner, destination string) string {
	result, err := run.Run(ctx, runner.Command{Name: "/sbin/route", Args: []string{"-n", "get", destination}})
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(result.Stdout)) {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "interface: "); ok {
			return name
		}
	}
	return ""
}

func foreignTunnel(iface, own string) bool {
	return strings.HasPrefix(iface, "utun") && iface != own
}

// tailscale reports whether the interface carries a tailnet address.
func tailscale(name string) bool {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil && tailnetAddresses.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}
