package workvpn

import (
	"net/netip"
	"slices"
	"strings"
)

// PathFacts are what a client check read of one name on this computer: the addresses its
// DNS returned, whether the lookup failed, the interface the route to the first address
// uses, the gateway's synthetic prefix and work routes, and whether the person turned the
// work VPN off here.
type PathFacts struct {
	Addresses  []netip.Addr
	LookupErr  error
	Route      string
	Synthetic  netip.Prefix
	WorkRoutes []netip.Prefix
	Off        bool
}

// Verdict is the check's verdict from the contract's closed set, optionally followed by
// ": " and what it means here. A name answered outside the gateway is direct when the
// person turned the VPN off, and not-protected when they did not.
func Verdict(f PathFacts) string {
	viaGateway, viaRoute, other := 0, 0, 0
	for _, addr := range f.Addresses {
		switch addr = addr.Unmap(); {
		case f.Synthetic.Contains(addr):
			viaGateway++
		case slices.ContainsFunc(f.WorkRoutes, func(p netip.Prefix) bool { return p.Contains(addr) }):
			viaRoute++
		default:
			other++
		}
	}
	switch {
	case f.LookupErr != nil:
		return "blocked: name does not resolve"
	case other > 0 && viaGateway+viaRoute == 0 && f.Off:
		return "direct: the work VPN is off on this computer, so public DNS answers the name"
	case other > 0 && viaGateway+viaRoute == 0:
		return "not-protected: system DNS returns addresses outside the gateway and work routes"
	case other > 0:
		return "partial: system DNS mixes gateway and other addresses"
	case !strings.HasPrefix(f.Route, "utun") && !strings.HasPrefix(f.Route, "tailscale"):
		return "not-routed: approve and accept the gateway's Tailscale routes"
	case viaRoute > 0:
		return "via-work-route"
	}
	return "via-gateway"
}
