// Package workvpn owns the shared gateway's VPN state and restricted work network.
package workvpn

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

const (
	Directory        = "/etc/sw-vpn"
	StateDirectory   = "/var/lib/sw-vpn"
	Socket           = "/run/sw-vpn/control.sock"
	ManagementSocket = "/run/sw-vpn/openvpn.sock"
	Interface        = "forge-vpn0"
	Protocol         = 1
	// ProxyMark labels gateway sockets that must leave through the work VPN.
	// It avoids the 0xff0000 bits that Tailscale reserves.
	ProxyMark = 0x46000000
	// ResponderAddress is the loopback DNS endpoint dnsmasq uses for hostname rules.
	ResponderAddress = "127.0.0.1:5353"
)

// ProxyPort receives every TCP connection to the synthetic prefix through an nftables redirect.
const ProxyPort = 15001

// DefaultSyntheticPrefix lies in 198.18.0.0/15, which RFC 2544 reserves for network
// testing, so it cannot overlap a real work or internet address.
//
// Pool partitioning across Somewhere gateway types (all within RFC 2544 198.18.0.0/15):
//   - Local host Split-Tunnel Gateways (tag:sw-vpn-gw): 8 x /20 slots in 198.18.0.0/17
//     (slot 0 = 198.18.0.0/20 .. slot 7 = 198.18.112.0/20).
//   - Cloud Work VPN Gateways (tag:sw-vpn-cw): 198.18.128.0/17 (disjoint from local slots).
//   - Non-advertised host-local native profiles: 198.19.0.0/16.
const (
	DefaultSyntheticPrefix    = "198.18.0.0/16"
	LocalGatewayPoolPrefix    = "198.18.0.0/17"
	DefaultLocalGatewayPrefix = "198.18.0.0/20"
	CloudGatewayPoolPrefix    = "198.18.128.0/17"
	HostLocalNativePrefix     = "198.19.0.0/16"
)

// Config contains a username and explicitly approved destinations, never an OTP.
type Config struct {
	Username   string   `json:"username"`
	Routes     []string `json:"routes"`
	DNSServer  string   `json:"dns_server"`
	DNSDomains []string `json:"dns_domains"`
	// ProxyDomains route these suffixes, with their subdomains, strictly fail-closed through the gateway proxy.
	ProxyDomains []string `json:"proxy_domains,omitempty"`
	// PreferDomains route through the gateway proxy while connected and fall back to public DNS when down.
	PreferDomains []string `json:"prefer_domains,omitempty"`
	// DirectDomains are exceptions, with their subdomains, resolved publicly outside the VPN.
	DirectDomains []string `json:"direct_domains,omitempty"`
	// DirectDNSServer resolves exceptions.
	DirectDNSServer string `json:"direct_dns_server,omitempty"`
	// SyntheticPrefix holds one address per rule name, advertised as a Tailscale route.
	SyntheticPrefix string `json:"synthetic_prefix,omitempty"`
}

// Synthetic returns the per-hostname address range.
func (c Config) Synthetic() netip.Prefix {
	if c.SyntheticPrefix == "" {
		return netip.MustParsePrefix(DefaultSyntheticPrefix)
	}
	p, err := netip.ParsePrefix(c.SyntheticPrefix)
	if err != nil {
		return netip.Prefix{}
	}
	return p
}

// TailnetRoutes are the routes the gateway advertises: approved work hosts and the synthetic prefix.
func (c Config) TailnetRoutes() []string {
	return append(c.AdvertisedRoutes(), c.Synthetic().String())
}

// DefaultDirectDNSServer is the public resolver used when DirectDNSServer is empty.
const DefaultDirectDNSServer = "1.1.1.1"

var (
	domainPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$`)
	protected     = []string{"0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "10.77.0.0/16", "192.168.122.0/24", "172.31.254.0/28", "224.0.0.0/3"}
)

// ValidSuffix accepts a lower-case DNS suffix with at least two labels.
func ValidSuffix(suffix string) bool {
	return len(suffix) <= 253 && strings.Contains(suffix, ".") && domainPattern.MatchString(suffix) && !strings.Contains(suffix, "..")
}

// Protected reports addresses that must never be a work destination.
func Protected(addr netip.Addr) bool {
	if !addr.Is4() {
		return true
	}
	for _, reserved := range protected {
		if netip.MustParsePrefix(reserved).Contains(addr) {
			return true
		}
	}
	return false
}

// Validate excludes management networks and requires the DNS upstream to use an approved work route.
func (c Config) Validate() error {
	if c.Username == "" || len(c.Username) > 128 || strings.ContainsAny(c.Username, "\r\n\x00\"\\") {
		return errors.New("VPN username is required and must not contain control or management-protocol characters")
	}
	if len(c.Routes) == 0 || len(c.Routes) > 64 {
		return errors.New("select between one and 64 explicit work IPv4 ranges")
	}
	var routes []netip.Prefix
	for _, value := range c.Routes {
		p, err := netip.ParsePrefix(value)
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			return fmt.Errorf("work route %q must be a canonical IPv4 CIDR", value)
		}
		for _, reserved := range protected {
			if p.Overlaps(netip.MustParsePrefix(reserved)) {
				return fmt.Errorf("work route %s overlaps management or reserved range %s", value, reserved)
			}
		}
		routes = append(routes, p)
	}
	dns, err := netip.ParseAddr(c.DNSServer)
	if err != nil || !dns.Is4() {
		return errors.New("provide an explicit VPN DNS upstream IPv4 address")
	}
	covered := false
	for _, p := range routes {
		covered = covered || p.Contains(dns)
	}
	if len(c.AdvertisedRoutes()) == 0 {
		return errors.New("provide at least one work destination beyond the DNS upstream")
	}
	if !covered {
		return errors.New("the DNS upstream must be covered by an explicit work route")
	}
	if len(c.DNSDomains) == 0 {
		return errors.New("provide the work DNS suffixes to forward")
	}
	for _, suffix := range c.DNSDomains {
		if !ValidSuffix(suffix) {
			return errors.New("invalid work DNS suffix")
		}
	}
	synthetic := c.Synthetic()
	if !synthetic.IsValid() || !synthetic.Addr().Is4() || synthetic != synthetic.Masked() || synthetic.Bits() < 16 || synthetic.Bits() > 24 || !netip.MustParsePrefix("198.18.0.0/15").Contains(synthetic.Addr()) {
		return errors.New("the synthetic prefix must be a canonical /16 to /24 inside 198.18.0.0/15")
	}
	return c.validateRules()
}

// LoadConfig reads the gateway's root-owned configuration.
func LoadConfig() (Config, error) {
	data, err := os.ReadFile(Directory + "/gateway.json")
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return c, err
	}
	return c, c.Validate()
}

// WriteConfig stores configuration privately on the retained disk.
func WriteConfig(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return atomicfile.Write(Directory+"/gateway.json", data, 0o600, 0o700)
}

// Firewall renders only Forge's table. Output rules also prevent local work traffic escaping when the VPN is down.
// Connections to the synthetic prefix are redirected to the proxy; other traffic to it,
// such as UDP, is never redirected and the forward chain drops it.
func (c Config) Firewall() string {
	return strings.NewReplacer(
		"{ROUTES}", strings.Join(c.Routes, ", "),
		"{VPN}", Interface,
		"{MARK}", fmt.Sprintf("%#x", ProxyMark),
		"{SYNTHETIC}", c.Synthetic().String(),
		"{PROXY}", fmt.Sprint(ProxyPort),
	).Replace(`table inet forge_work_vpn {
 set work_v4 { type ipv4_addr; flags interval; auto-merge; elements = { {ROUTES} } }
 chain prerouting {
  type nat hook prerouting priority dstnat; policy accept;
  iifname "tailscale0" ip daddr {SYNTHETIC} meta l4proto tcp redirect to :{PROXY}
 }
 chain forward {
  type filter hook forward priority -10; policy accept;
  iifname "tailscale0" oifname "{VPN}" ip daddr @work_v4 accept
  iifname "{VPN}" oifname "tailscale0" ip saddr @work_v4 ct state established,related accept
  iifname "tailscale0" drop
  oifname "tailscale0" drop
 }
 chain output {
  type filter hook output priority -10; policy accept;
  ip daddr @work_v4 oifname != "{VPN}" drop
  meta mark {MARK} oifname != "{VPN}" drop
 }
 chain input {
  type filter hook input priority -10; policy accept;
  iifname "lo" accept
  iifname "{VPN}" ct state established,related accept
  iifname "{VPN}" drop
  iifname != "tailscale0" udp dport 53 drop
  iifname != "tailscale0" tcp dport 53 drop
  iifname != "tailscale0" tcp dport {PROXY} drop
 }
 chain nat {
  type nat hook postrouting priority 90; policy accept;
  ip saddr 100.64.0.0/10 oifname "{VPN}" ip daddr @work_v4 masquerade
 }
}
`)
}

// DNSConfig forwards only approved suffixes and accepts queries only on the tailnet interface.
func (c Config) DNSConfig() string {
	text := "keep-in-foreground\nbind-dynamic\ninterface=tailscale0\nexcept-interface=lo\nno-resolv\nno-hosts\ndomain-needed\nlog-facility=/dev/null\n"
	// dnsmasq prefers the longest match. A repeated suffix would become an alternative
	// server, so each suffix appears once.
	for _, rule := range c.ProxyDomains {
		text += "server=/" + rule + "/" + strings.Replace(ResponderAddress, ":", "#", 1) + "\n"
	}
	for _, name := range c.DirectDomains {
		text += "server=/" + name + "/" + c.directDNS() + "\n"
	}
	for _, suffix := range c.DNSDomains {
		// A plain VPN DNS suffix inside a rule would otherwise override the rule as a longer match.
		if !c.hasRuleCovering(suffix) && !slices.Contains(c.DirectDomains, suffix) {
			text += "server=/" + suffix + "/" + c.DNSServer + "\n"
		}
	}
	// A catch-all local zone prevents unmatched queries reaching a public resolver.
	return text + "local=/#/\n"
}

// AdvertisedRoutes omits a dedicated upstream DNS host route used only by the gateway.
func (c Config) AdvertisedRoutes() []string {
	var routes []string
	for _, route := range c.Routes {
		if route != c.DNSServer+"/32" {
			routes = append(routes, route)
		}
	}
	return routes
}
