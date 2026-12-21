package localgw

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

var blockedCIDRPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // this network
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback
	netip.MustParsePrefix("169.254.0.0/16"), // link-local
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT / Tailscale
	netip.MustParsePrefix("198.18.0.0/15"),  // RFC 2544 Layer 1/2 supernet
	netip.MustParsePrefix("224.0.0.0/4"),    // multicast
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved / broadcast
}

// VetCIDRPrefix rejects invalid, non-IPv4, overly broad (< /8), reserved,
// RFC 2544, CGNAT, and host-local-interface-overlapping prefixes.
func VetCIDRPrefix(prefix netip.Prefix, localSubnets []netip.Prefix) error {
	if !prefix.IsValid() {
		return errors.New("invalid CIDR prefix")
	}
	if !prefix.Addr().Is4() {
		return fmt.Errorf("CIDR prefix %s must be IPv4", prefix)
	}
	p := prefix.Masked()
	if p.Bits() < 8 || p.Bits() > 32 {
		return fmt.Errorf("CIDR prefix %s length /%d out of allowed range [8, 32]", p, p.Bits())
	}
	for _, blocked := range blockedCIDRPrefixes {
		if p.Overlaps(blocked) {
			return fmt.Errorf("CIDR prefix %s overlaps blocked range %s", p, blocked)
		}
	}
	for _, local := range localSubnets {
		if !local.IsValid() || !local.Addr().Is4() {
			continue
		}
		lm := local.Masked()
		if lm.Bits() == 0 {
			continue
		}
		if p.Overlaps(lm) {
			return fmt.Errorf("CIDR prefix %s overlaps local interface subnet %s", p, lm)
		}
	}
	return nil
}

// localInterfaceSubnets returns the IPv4 subnets attached to up, non-loopback
// host interfaces excluding excludeIfName.
func localInterfaceSubnets(excludeIfName string) []netip.Prefix {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	exclude := strings.TrimSpace(excludeIfName)
	var out []netip.Prefix
	for _, iface := range ifaces {
		if exclude != "" && iface.Name == exclude {
			continue
		}
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 || ones <= 0 {
				continue
			}
			addr := netip.AddrFrom4([4]byte{v4[0], v4[1], v4[2], v4[3]})
			out = append(out, netip.PrefixFrom(addr, ones).Masked())
		}
	}
	return out
}

// SetCIDRRoutes replaces the gateway's active userspace-tunnel CIDR routing
// table with a normalized, longest-prefix-first copy of routes.
func (g *Gateway) SetCIDRRoutes(routes []CIDRRoute) {
	clean := make([]CIDRRoute, 0, len(routes))
	for _, r := range routes {
		profileID := strings.TrimSpace(r.ProfileID)
		if profileID == "" || !r.Prefix.IsValid() || !r.Prefix.Addr().Is4() {
			continue
		}
		clean = append(clean, CIDRRoute{
			Prefix:    r.Prefix.Masked(),
			ProfileID: profileID,
			PolicyGen: r.PolicyGen,
		})
	}
	slices.SortFunc(clean, func(a, b CIDRRoute) int {
		if c := cmp.Compare(b.Prefix.Bits(), a.Prefix.Bits()); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ProfileID, b.ProfileID); c != 0 {
			return c
		}
		return a.Prefix.Addr().Compare(b.Prefix.Addr())
	})
	g.cidrMu.Lock()
	g.cidrRoutes = clean
	g.cidrMu.Unlock()
	g.RevokeStaleUDPSessions()
}

// LookupCIDR performs longest-prefix match against active userspace-tunnel CIDR
// routes, breaking equal-prefix ties deterministically by ProfileID.
func (g *Gateway) LookupCIDR(ip netip.Addr) (CIDRRoute, bool) {
	u := ip.Unmap()
	if !u.Is4() {
		return CIDRRoute{}, false
	}
	g.cidrMu.RLock()
	defer g.cidrMu.RUnlock()
	for _, r := range g.cidrRoutes {
		if r.Prefix.Contains(u) {
			return r, true
		}
	}
	return CIDRRoute{}, false
}

func vetAndSortCIDRRoutes(routes []CIDRRoute, localSubnets []netip.Prefix) ([]CIDRRoute, []string) {
	if len(routes) == 0 {
		return nil, nil
	}
	valid := make([]CIDRRoute, 0, len(routes))
	rejectedSeen := make(map[string]struct{})
	var rejected []string
	for _, r := range routes {
		profileID := strings.TrimSpace(r.ProfileID)
		if profileID == "" {
			continue
		}
		if err := VetCIDRPrefix(r.Prefix, localSubnets); err != nil {
			key := r.Prefix.String()
			if r.Prefix.IsValid() {
				key = r.Prefix.Masked().String()
			}
			if key != "" {
				if _, dup := rejectedSeen[key]; !dup {
					rejectedSeen[key] = struct{}{}
					rejected = append(rejected, key)
				}
			}
			continue
		}
		valid = append(valid, CIDRRoute{
			Prefix:    r.Prefix.Masked(),
			ProfileID: profileID,
			PolicyGen: r.PolicyGen,
		})
	}
	slices.Sort(rejected)
	if len(valid) == 0 {
		return nil, rejected
	}
	slices.SortFunc(valid, func(a, b CIDRRoute) int {
		if c := cmp.Compare(b.Prefix.Bits(), a.Prefix.Bits()); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ProfileID, b.ProfileID); c != 0 {
			return c
		}
		return a.Prefix.Addr().Compare(b.Prefix.Addr())
	})
	seen := make(map[netip.Prefix]struct{}, len(valid))
	out := make([]CIDRRoute, 0, len(valid))
	for _, r := range valid {
		if _, dup := seen[r.Prefix]; dup {
			continue
		}
		seen[r.Prefix] = struct{}{}
		out = append(out, r)
	}
	return out, rejected
}

func cidrRoutePrefixes(routes []CIDRRoute) []netip.Prefix {
	if len(routes) == 0 {
		return nil
	}
	out := make([]netip.Prefix, len(routes))
	for i, r := range routes {
		out[i] = r.Prefix
	}
	return out
}

func cidrRouteStrings(routes []CIDRRoute) []string {
	if len(routes) == 0 {
		return nil
	}
	out := make([]string, len(routes))
	for i, r := range routes {
		out[i] = r.Prefix.String()
	}
	slices.Sort(out)
	return out
}

func cidrRouteOwners(routes []CIDRRoute) map[string]string {
	if len(routes) == 0 {
		return nil
	}
	out := make(map[string]string, len(routes))
	for _, r := range routes {
		out[r.Prefix.String()] = r.ProfileID
	}
	return out
}
