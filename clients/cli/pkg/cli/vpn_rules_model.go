package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"gopkg.in/yaml.v3"
)

const defaultSyntheticPrefix = "198.18.0.0/16"

var dnsNamePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

type vpnRules struct {
	ProxyDomains    []string `json:"proxy_domains"`
	PreferDomains   []string `json:"prefer_domains,omitempty"`
	DirectDomains   []string `json:"direct_domains"`
	DirectDNSServer string   `json:"direct_dns_server"`
	DNSDomains      []string `json:"dns_domains"`
	Routes          []string `json:"routes"`
	SyntheticPrefix string   `json:"synthetic_prefix"`
	DNSAddress      string   `json:"dns_address"`
}

type vpnRuleChange struct {
	Action string `json:"action"`
	Name   string `json:"name"`
}

type vpnRuleEntry struct {
	Name   string `yaml:"name"`
	Why    string `yaml:"why"`
	Policy string `yaml:"policy,omitempty"`
}

type vpnRuleSet struct {
	Rules      []vpnRuleEntry `yaml:"rules"`
	Exceptions []vpnRuleEntry `yaml:"exceptions"`
}

type vpnDesiredRules struct {
	ProxyDomains  []string
	PreferDomains []string
	DirectDomains []string
}

func normalDNSName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func validDNSSuffix(suffix string) bool {
	return len(suffix) <= 253 && strings.Contains(suffix, ".") && dnsNamePattern.MatchString(suffix) && !strings.Contains(suffix, "..")
}

func loadVPNRuleSet(path string) (vpnRuleSet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return vpnRuleSet{}, err
	}
	var set vpnRuleSet
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&set); err != nil {
		return vpnRuleSet{}, fmt.Errorf("rules file %s: %w", path, err)
	}
	for _, entry := range set.Rules {
		if entry.Why == "" {
			return vpnRuleSet{}, fmt.Errorf("rules file entry %q needs a why", entry.Name)
		}
		switch entry.Policy {
		case "", "strict", "prefer-vpn", "direct":
		default:
			return vpnRuleSet{}, fmt.Errorf("rules file entry %q has unknown policy %q; use strict, prefer-vpn or direct", entry.Name, entry.Policy)
		}
	}
	for _, entry := range set.Exceptions {
		if entry.Why == "" {
			return vpnRuleSet{}, fmt.Errorf("rules file entry %q needs a why", entry.Name)
		}
		if entry.Policy != "" && entry.Policy != "direct" {
			return vpnRuleSet{}, fmt.Errorf("exception %q must not override policy %q", entry.Name, entry.Policy)
		}
	}
	if len(set.Rules) == 0 {
		return vpnRuleSet{}, errors.New("rules file has no rules")
	}
	return set, nil
}

func (s vpnRuleSet) desired() vpnDesiredRules {
	d := vpnDesiredRules{ProxyDomains: []string{}, PreferDomains: []string{}, DirectDomains: []string{}}
	for _, entry := range s.Rules {
		name := normalDNSName(entry.Name)
		switch entry.Policy {
		case "direct":
			d.DirectDomains = append(d.DirectDomains, name)
		case "prefer-vpn":
			d.PreferDomains = append(d.PreferDomains, name)
		default:
			d.ProxyDomains = append(d.ProxyDomains, name)
		}
	}
	for _, entry := range s.Exceptions {
		d.DirectDomains = append(d.DirectDomains, normalDNSName(entry.Name))
	}
	slices.Sort(d.ProxyDomains)
	slices.Sort(d.PreferDomains)
	slices.Sort(d.DirectDomains)
	return d
}

func diffVPNRules(current vpnRules, desired vpnDesiredRules) []vpnRuleChange {
	var out []vpnRuleChange
	for _, name := range current.ProxyDomains {
		if !slices.Contains(desired.ProxyDomains, name) {
			out = append(out, vpnRuleChange{Action: "remove", Name: name})
		}
	}
	for _, name := range desired.ProxyDomains {
		if !slices.Contains(current.ProxyDomains, name) {
			out = append(out, vpnRuleChange{Action: "add", Name: name})
		}
	}
	for _, name := range current.PreferDomains {
		if !slices.Contains(desired.PreferDomains, name) {
			out = append(out, vpnRuleChange{Action: "remove", Name: name})
		}
	}
	for _, name := range desired.PreferDomains {
		if !slices.Contains(current.PreferDomains, name) {
			out = append(out, vpnRuleChange{Action: "add", Name: name})
		}
	}
	for _, name := range current.DirectDomains {
		if !slices.Contains(desired.DirectDomains, name) {
			out = append(out, vpnRuleChange{Action: "unexclude", Name: name})
		}
	}
	for _, name := range desired.DirectDomains {
		if !slices.Contains(current.DirectDomains, name) {
			out = append(out, vpnRuleChange{Action: "exclude", Name: name})
		}
	}
	return out
}

func vpnRulesFromRows(rows []contract.HostnameRuleRow) vpnRules {
	r := vpnRules{ProxyDomains: []string{}, DirectDomains: []string{}, DNSDomains: []string{}, Routes: []string{}}
	for _, row := range rows {
		switch row.Kind {
		case contract.HostnameRuleRowKindRule:
			r.ProxyDomains = append(r.ProxyDomains, row.Name)
		case contract.HostnameRuleRowKindException:
			r.DirectDomains = append(r.DirectDomains, row.Name)
		case contract.HostnameRuleRowKindDNS:
			r.DNSDomains = append(r.DNSDomains, row.Name)
		case contract.HostnameRuleRowKindRoute:
			r.Routes = append(r.Routes, row.Name)
		case contract.HostnameRuleRowKindGateway:
			if row.SyntheticPrefix != nil {
				r.SyntheticPrefix = *row.SyntheticPrefix
			}
			if row.DirectDNSServer != nil {
				r.DirectDNSServer = *row.DirectDNSServer
			}
			if row.DNSAddress != nil {
				r.DNSAddress = *row.DNSAddress
			}
		}
	}
	slices.Sort(r.ProxyDomains)
	slices.Sort(r.DirectDomains)
	slices.Sort(r.DNSDomains)
	slices.Sort(r.Routes)
	return r
}

func vpnRulesFromRowDocuments(documents []json.RawMessage) vpnRules {
	var rows []contract.HostnameRuleRow
	for _, doc := range documents {
		var row contract.HostnameRuleRow
		if json.Unmarshal(doc, &row) == nil {
			rows = append(rows, row)
		}
	}
	return vpnRulesFromRows(rows)
}

func vpnRulesToContract(r vpnRules) contract.HostnameRules {
	out := contract.HostnameRules{
		ContractVersion: contract.ContractVersionV9,
		ProxyDomains:    nonNilStrings(r.ProxyDomains),
		DirectDomains:   nonNilStrings(r.DirectDomains),
		DirectDNSServer: r.DirectDNSServer,
		DNSDomains:      nonNilStrings(r.DNSDomains),
		Routes:          nonNilStrings(r.Routes),
		SyntheticPrefix: r.SyntheticPrefix,
	}
	if r.DNSAddress != "" {
		addr := r.DNSAddress
		out.DNSAddress = &addr
	}
	return out
}

func vpnRulesFromContract(r contract.HostnameRules) vpnRules {
	addr := ""
	if r.DNSAddress != nil {
		addr = *r.DNSAddress
	}
	return vpnRules{
		ProxyDomains:    r.ProxyDomains,
		DirectDomains:   r.DirectDomains,
		DirectDNSServer: r.DirectDNSServer,
		DNSDomains:      r.DNSDomains,
		Routes:          r.Routes,
		SyntheticPrefix: r.SyntheticPrefix,
		DNSAddress:      addr,
	}
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func buildToContract(b version.Build) contract.BuildInfo {
	out := contract.BuildInfo{
		Commit:   b.Commit,
		Modified: b.Modified,
	}
	if b.Version != "" {
		v := b.Version
		out.Version = &v
	}
	if !b.Date.IsZero() {
		d := b.Date.UTC()
		out.CommitTime = &d
	}
	return out
}

func buildFromContract(c contract.BuildInfo) version.Build {
	b := version.Build{
		Commit:   c.Commit,
		Modified: c.Modified,
	}
	if c.Version != nil {
		b.Version = *c.Version
	}
	if c.CommitTime != nil {
		b.Date = *c.CommitTime
	}
	return b
}

func checkVPNDaemonBinary(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() || info.Size() < 4 {
		return fmt.Errorf("%s is not a valid Linux ELF binary", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var magic [4]byte
	if _, err := f.Read(magic[:]); err != nil {
		return err
	}
	if magic != [4]byte{0x7f, 'E', 'L', 'F'} {
		return fmt.Errorf("%s is not a Linux ELF binary", path)
	}
	return nil
}

type vpnPathFacts struct {
	Synthetic  netip.Prefix
	WorkRoutes []netip.Prefix
	Addresses  []netip.Addr
	LookupErr  error
	Route      string
	Off        bool
}

func vpnPathVerdict(f vpnPathFacts) (contract.HostnameCheckVerdict, string) {
	if f.LookupErr != nil {
		if f.Off {
			return contract.HostnameCheckVerdictBlocked, "VPN is switched off and the resolver guard blocks public resolution"
		}
		return contract.HostnameCheckVerdictBlocked, f.LookupErr.Error()
	}
	if len(f.Addresses) == 0 {
		return contract.HostnameCheckVerdictBlocked, "no addresses returned"
	}
	inSynthetic, inWork, outside := 0, 0, 0
	for _, raw := range f.Addresses {
		addr := raw.Unmap()
		switch {
		case f.Synthetic.IsValid() && f.Synthetic.Contains(addr):
			inSynthetic++
		case slices.ContainsFunc(f.WorkRoutes, func(p netip.Prefix) bool { return p.Contains(addr) }):
			inWork++
		default:
			outside++
		}
	}
	switch {
	case inSynthetic > 0 && outside == 0 && inWork == 0:
		return contract.HostnameCheckVerdictViaGateway, ""
	case inWork > 0 && outside == 0 && inSynthetic == 0:
		return contract.HostnameCheckVerdictViaWorkRoute, ""
	case outside == len(f.Addresses):
		return contract.HostnameCheckVerdictNotProtected, "system DNS returns addresses outside the gateway and work routes"
	default:
		return contract.HostnameCheckVerdictPartial, "addresses mix gateway and non-gateway destinations"
	}
}
