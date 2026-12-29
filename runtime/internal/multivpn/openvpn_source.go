package multivpn

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runner"
)

// A static /32 can retain an obsolete source after a DHCP change on macOS.
// Bind the temporary OpenVPN client to the current source for the same gateway.
// Never delete a route, change a saved profile or change the outgoing interface.
func darwinVPNSource(ctx context.Context, endpoint netip.Addr) netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	query := func(args ...string) string {
		res, err := (runner.ExecRunner{}).Run(ctx, runner.Command{Name: "/sbin/route", Args: args})
		if err != nil {
			return ""
		}
		return string(res.Stdout)
	}
	route := query("-n", "get", "-net", endpoint.String()+"/32")
	if !strings.Contains(route, "STATIC") {
		return netip.Addr{}
	}
	gateway, ok := redundantEndpointRoute(endpoint, route, query("-n", "get", "default"))
	if !ok {
		return netip.Addr{}
	}
	return validatedVPNSource(ctx, gateway, endpoint, udpSource)
}

// UDP connect selects a source without transmitting a packet. Keep the original
// configuration if binding that source to the server would still fail.
func validatedVPNSource(ctx context.Context, gateway, endpoint netip.Addr, probe func(context.Context, netip.Addr, netip.Addr) (netip.Addr, error)) netip.Addr {
	local, err := probe(ctx, gateway, netip.Addr{})
	if err != nil || !local.Is4() || !local.IsGlobalUnicast() {
		return netip.Addr{}
	}
	if bound, err := probe(ctx, endpoint, local); err != nil || bound != local {
		return netip.Addr{}
	}
	return local
}

func udpSource(ctx context.Context, peer, source netip.Addr) (netip.Addr, error) {
	var d net.Dialer
	if source.IsValid() {
		d.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(source, 0))
	}
	conn, err := d.DialContext(ctx, "udp4", netip.AddrPortFrom(peer, 1194).String())
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	addr, err := netip.ParseAddrPort(conn.LocalAddr().String())
	return addr.Addr().Unmap(), err
}

func redundantEndpointRoute(ip netip.Addr, host, fallback string) (netip.Addr, bool) {
	parse := func(s string) map[string]string {
		fields := map[string]string{}
		for line := range strings.SplitSeq(s, "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		return fields
	}
	h, d := parse(host), parse(fallback)
	gw, err := netip.ParseAddr(h["gateway"])
	flags := "," + strings.Trim(h["flags"], "<>") + ","
	hostRoute := h["mask"] == "255.255.255.255" || (h["mask"] == "" && strings.Contains(flags, ",HOST,"))
	if err != nil || !gw.Is4() || !gw.IsGlobalUnicast() || h["destination"] != ip.String() ||
		!hostRoute || d["destination"] != "default" ||
		h["gateway"] != d["gateway"] || h["interface"] != d["interface"] || !strings.HasPrefix(h["interface"], "en") ||
		!strings.Contains(flags, ",STATIC,") || !strings.Contains(flags, ",GATEWAY,") ||
		strings.Contains(flags, ",REJECT,") || strings.Contains(flags, ",BLACKHOLE,") || strings.Contains(flags, ",IFSCOPE,") {
		return netip.Addr{}, false
	}
	return gw, true
}

// Only a single UDP remote with an ephemeral source port is safe to pin.
// Indices come from the normalizer's directive scan, never from inline key material.
func bindVPNSource(lines []string, remote, nobind int, proto string, lookup func(netip.Addr) netip.Addr) {
	if remote < 0 || nobind < 0 {
		return
	}
	fields := strings.Fields(lines[remote])
	if len(fields) < 2 {
		return
	}
	if len(fields) > 3 {
		proto = fields[3]
	}
	if proto != "" && proto != "udp" && proto != "udp4" {
		return
	}
	ip, err := netip.ParseAddr(fields[1])
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
		return
	}
	if source := lookup(ip); source.Is4() && source.IsGlobalUnicast() {
		lines[nobind] = "local " + source.String() + "\nlport 0"
	}
}
