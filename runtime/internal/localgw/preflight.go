package localgw

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

func isRouteAbsentError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such process") ||
		strings.Contains(msg, "not in table") ||
		strings.Contains(msg, "cannot find")
}

func sortedPrefixes(in map[netip.Prefix]struct{}) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for p := range in {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		switch {
		case a.Bits() < b.Bits():
			return -1
		case a.Bits() > b.Bits():
			return 1
		default:
			return 0
		}
	})
	return out
}

type routeEntry struct {
	prefix netip.Prefix
	iface  string
	table  string
}

func findConflictingRoute(supernet netip.Prefix, ignoreIface string, routes []routeEntry) error {
	supernet = supernet.Masked()
	ignore := strings.TrimSpace(ignoreIface)
	for _, r := range routes {
		if !r.prefix.IsValid() || !r.prefix.Addr().Is4() || r.prefix.Bits() == 0 {
			continue
		}
		if ignore != "" && r.iface == ignore {
			continue
		}
		pfx := r.prefix.Masked()
		if pfx.Overlaps(supernet) {
			if r.table != "" {
				return fmt.Errorf("%w: route %s via %s (table %s)", ErrRouteConflict, pfx, r.iface, r.table)
			}
			return fmt.Errorf("%w: route %s via %s", ErrRouteConflict, pfx, r.iface)
		}
	}
	return nil
}

func parseLinuxIPRoutes(output string) []routeEntry {
	var out []routeEntry
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		dest := fields[0]
		switch dest {
		case "default", "broadcast", "local", "multicast", "unreachable", "blackhole", "prohibit":
			continue
		}
		pfx, err := parseIPOrPrefix(dest)
		if err != nil {
			continue
		}
		entry := routeEntry{prefix: pfx}
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "dev":
				entry.iface = fields[i+1]
			case "table":
				entry.table = fields[i+1]
			}
		}
		out = append(out, entry)
	}
	return out
}

func parseDarwinNetstatRoutes(output string) []routeEntry {
	var out []routeEntry
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		dest := fields[0]
		if dest == "Destination" || dest == "default" || dest == "Routing" || dest == "Internet:" {
			continue
		}
		pfx, err := parseDarwinDestination(dest)
		if err != nil {
			continue
		}
		iface := fields[len(fields)-1]
		out = append(out, routeEntry{
			prefix: pfx,
			iface:  iface,
		})
	}
	return out
}

func parseIPOrPrefix(raw string) (netip.Prefix, error) {
	if strings.Contains(raw, "/") {
		return netip.ParsePrefix(raw)
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	ip = ip.Unmap()
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

// parseDarwinDestination parses netstat -rn -f inet destinations like "198.19/16" or "198.19.252.1".
func parseDarwinDestination(dest string) (netip.Prefix, error) {
	if !strings.Contains(dest, "/") {
		return parseIPOrPrefix(dest)
	}
	ipPart, bitsPart, ok := strings.Cut(dest, "/")
	if !ok {
		return netip.Prefix{}, fmt.Errorf("invalid destination %q", dest)
	}
	octets := strings.Split(ipPart, ".")
	for len(octets) < 4 {
		octets = append(octets, "0")
	}
	if len(octets) != 4 {
		return netip.Prefix{}, fmt.Errorf("invalid destination %q", dest)
	}
	return netip.ParsePrefix(strings.Join(octets, ".") + "/" + bitsPart)
}
