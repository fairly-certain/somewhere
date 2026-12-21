package localgw

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// parseScutilShowDNS extracts ServerAddresses and SupplementalMatchDomains
// entries from `scutil` `show <key>` output.
func parseScutilShowDNS(output string) (servers []string, domains []string) {
	section := ""
	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "ServerAddresses :") {
			section = "servers"
			continue
		}
		if strings.HasPrefix(trimmed, "SupplementalMatchDomains :") {
			section = "domains"
			continue
		}
		if trimmed == "}" {
			section = ""
			continue
		}
		if section == "" {
			continue
		}
		_, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}
		switch section {
		case "servers":
			servers = append(servers, val)
		case "domains":
			domains = append(domains, normalizeDomain(val))
		}
	}
	return servers, domains
}

// verifyScutilDNSOutput verifies that a `scutil` `show <key>` readback contains
// wantIP in ServerAddresses and exactly the normalized domain set wantDomains in
// SupplementalMatchDomains.
func verifyScutilDNSOutput(output string, wantIP netip.Addr, wantDomains []string) error {
	wantNorm := dedupSortedDomains(wantDomains)
	servers, gotDomains := parseScutilShowDNS(output)
	if !slices.Contains(servers, wantIP.Unmap().String()) {
		return fmt.Errorf("scutil readback missing DNS IP %s (got servers=%v)", wantIP, servers)
	}
	gotNorm := dedupSortedDomains(gotDomains)
	if !slices.Equal(gotNorm, wantNorm) {
		return fmt.Errorf("scutil readback domain mismatch (got=%v want=%v)", gotNorm, wantNorm)
	}
	return nil
}
