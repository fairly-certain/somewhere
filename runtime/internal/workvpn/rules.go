package workvpn

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// RulePolicy decides how the gateway handles a matching hostname when the tunnel is down.
type RulePolicy string

const (
	// RuleNone means no hostname rule matched.
	RuleNone RulePolicy = ""
	// RuleStrict routes through the VPN and fails closed when the tunnel is down.
	RuleStrict RulePolicy = "strict"
	// RulePreferVPN routes through the VPN when connected and falls back to public DNS when down.
	RulePreferVPN RulePolicy = "prefer-vpn"
	// RuleDirect always resolves publicly outside the VPN.
	RuleDirect RulePolicy = "direct"
)

// Rules is the non-secret view of how the gateway treats work destinations.
type Rules struct {
	ProxyDomains    []string `json:"proxy_domains"`
	PreferDomains   []string `json:"prefer_domains,omitempty"`
	DirectDomains   []string `json:"direct_domains"`
	DirectDNSServer string   `json:"direct_dns_server"`
	DNSDomains      []string `json:"dns_domains"`
	Routes          []string `json:"routes"`
	SyntheticPrefix string   `json:"synthetic_prefix"`
	// DNSAddress is the gateway's Tailscale IPv4, where clients send rule DNS queries.
	DNSAddress string `json:"dns_address,omitempty"`
}

// Rules reports the saved configuration without the username. DNSDomains lists only
// suffixes that a hostname rule does not replace.
func (c Config) Rules() Rules {
	dns := slices.DeleteFunc(slices.Clone(c.DNSDomains), c.hasRuleCovering)
	return Rules{
		ProxyDomains:    append([]string{}, c.ProxyDomains...),
		PreferDomains:   append([]string{}, c.PreferDomains...),
		DirectDomains:   append([]string{}, c.DirectDomains...),
		DirectDNSServer: c.directDNS(),
		DNSDomains:      append([]string{}, dns...),
		Routes:          c.AdvertisedRoutes(),
		SyntheticPrefix: c.Synthetic().String(),
	}
}

func (c Config) directDNS() string {
	if c.DirectDNSServer == "" {
		return DefaultDirectDNSServer
	}
	return c.DirectDNSServer
}

func normalName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func under(name, suffix string) bool { return name == suffix || strings.HasSuffix(name, "."+suffix) }

// hasRuleCovering reports whether a strict or prefer-vpn rule covers name.
func (c Config) hasRuleCovering(name string) bool {
	for _, rule := range c.ProxyDomains {
		if under(name, rule) {
			return true
		}
	}
	for _, rule := range c.PreferDomains {
		if under(name, rule) {
			return true
		}
	}
	return false
}

// RuleFor returns the effective policy and matched suffix for name using longest-suffix
// precedence across direct, strict (ProxyDomains) and prefer-vpn (PreferDomains) rules.
func (c Config) RuleFor(name string) (RulePolicy, string) {
	name = normalName(name)
	if _, err := netip.ParseAddr(name); err == nil || name == "" {
		return RuleNone, ""
	}
	bestPolicy := RuleNone
	bestSuffix := ""
	consider := func(list []string, policy RulePolicy) {
		for _, suffix := range list {
			if !under(name, suffix) {
				continue
			}
			if len(suffix) > len(bestSuffix) || (len(suffix) == len(bestSuffix) && policyRank(policy) > policyRank(bestPolicy)) {
				bestPolicy, bestSuffix = policy, suffix
			}
		}
	}
	consider(c.PreferDomains, RulePreferVPN)
	consider(c.ProxyDomains, RuleStrict)
	consider(c.DirectDomains, RuleDirect)
	return bestPolicy, bestSuffix
}

func policyRank(p RulePolicy) int {
	switch p {
	case RuleDirect:
		return 3
	case RuleStrict:
		return 2
	case RulePreferVPN:
		return 1
	default:
		return 0
	}
}

// ProxyRule returns the hostname rule covering name, ignoring case and a trailing dot.
// Direct exceptions are not covered.
func (c Config) ProxyRule(name string) (string, bool) {
	policy, suffix := c.RuleFor(name)
	if policy == RuleStrict || policy == RulePreferVPN {
		return suffix, true
	}
	return "", false
}

func (c Config) validateRules() error {
	if len(c.ProxyDomains)+len(c.PreferDomains) > 32 || len(c.DirectDomains) > 32 {
		return errors.New("select at most 32 hostname rules and 32 exceptions")
	}
	seen := map[string]bool{}
	for _, rule := range append(slices.Clone(c.ProxyDomains), c.PreferDomains...) {
		if !ValidSuffix(rule) || seen[rule] {
			return fmt.Errorf("hostname rule %q must be a unique lower-case DNS suffix", rule)
		}
		if under(rule, "ts.net") {
			return errors.New("hostname rules must not cover Tailscale names")
		}
		seen[rule] = true
	}
	for _, name := range c.DirectDomains {
		if !ValidSuffix(name) || seen[name] {
			return fmt.Errorf("exception %q must be a unique lower-case DNS name that is not also a rule", name)
		}
		seen[name] = true
	}
	if c.DirectDNSServer != "" {
		addr, err := netip.ParseAddr(c.DirectDNSServer)
		if err != nil || !addr.Is4() || Protected(addr) || addr.IsPrivate() {
			return errors.New("the direct DNS server must be a public IPv4 address")
		}
		for _, route := range c.Routes {
			if netip.MustParsePrefix(route).Contains(addr) {
				return errors.New("the direct DNS server must not use a work route")
			}
		}
	}
	return nil
}

// EditRules adds or removes one hostname rule, prefer-vpn rule or exception and validates the result.
func EditRules(c Config, action, name string) (Config, error) {
	name = normalName(name)
	list := &c.ProxyDomains
	switch action {
	case "exclude", "unexclude":
		list = &c.DirectDomains
	case "prefer", "unprefer":
		list = &c.PreferDomains
	}
	present := slices.Contains(*list, name)
	switch action {
	case "add", "prefer", "exclude":
		if present {
			return c, nil
		}
		*list = append(slices.Clone(*list), name)
		slices.Sort(*list)
	case "remove", "unprefer", "unexclude":
		if !present {
			return c, errors.New("no matching rule or exception for " + name)
		}
		*list = slices.DeleteFunc(slices.Clone(*list), func(s string) bool { return s == name })
	default:
		return c, errors.New("rules action must be add, remove, prefer, unprefer, exclude or unexclude")
	}
	return c, c.Validate()
}

// ProtectEndpoint excludes the work VPN server's name when a rule covers it, so clients
// such as a fallback VPN app still resolve the server's public address.
func ProtectEndpoint(c Config, host string) (Config, bool) {
	host = normalName(host)
	if _, ok := c.ProxyRule(host); !ok || !ValidSuffix(host) {
		return c, false
	}
	c.DirectDomains = append(slices.Clone(c.DirectDomains), host)
	slices.Sort(c.DirectDomains)
	return c, true
}

// RemoteHost reads the server name from the installed OpenVPN profile.
func RemoteHost() (string, error) { return ProfileRemoteHost(Directory + "/client.conf") }

// ProfileRemoteHost reads the server name from an OpenVPN profile.
func ProfileRemoteHost(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if fields := strings.Fields(scanner.Text()); len(fields) >= 2 && fields[0] == "remote" {
			return fields[1], nil
		}
	}
	return "", errors.New("installed profile has no remote server")
}
