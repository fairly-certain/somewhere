package workvpn

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

// VPNStatusContract converts the gateway's control status to the app contract. A state
// this Forge does not know means the gateway is newer, so it fails instead of guessing.
func VPNStatusContract(s Status) (contract.VPNStatus, error) {
	state := contract.VPNState(s.State)
	if !state.Valid() {
		return contract.VPNStatus{}, fmt.Errorf("%w: unknown VPN state %q", ErrGatewayIncompatible, s.State)
	}
	out := contract.VPNStatus{ContractVersion: contract.ContractVersionV9, State: state, DesiredConnected: s.Desired}
	if s.AttemptID != "" && state == contract.VPNStateNeedsCode {
		out.AttemptID = &s.AttemptID
	}
	if s.Problem != "" {
		out.Problem = &s.Problem
	}
	return out, nil
}

// HealthContract converts the gateway's health report to the app contract.
func HealthContract(h *Health) *contract.Health {
	if h == nil {
		return nil
	}
	out := &contract.Health{Ok: len(h.Problems) == 0, Services: h.Services, Problems: h.Problems}
	if out.Services == nil {
		out.Services = map[string]string{}
	}
	if out.Problems == nil {
		out.Problems = []string{}
	}
	if h.Tunnel != "" {
		out.Tunnel = &h.Tunnel
	}
	if len(h.UnapprovedRoutes) > 0 {
		routes := slices.Clone(h.UnapprovedRoutes)
		out.UnapprovedRoutes = &routes
	}
	if h.VPNDNS != "" {
		out.VPNDNS = &h.VPNDNS
	}
	out.KeyExpiry = h.KeyExpiry
	out.Daemon = h.Daemon
	out.ControlService = h.ControlService
	if p := h.Proxy; p != nil {
		proxy := &contract.ProxyStats{Started: p.Started, Proxied: count(p.Proxied), Failed: count(p.Failed), RecentFailures: []contract.ProxyFailure{}}
		for _, f := range p.Recent {
			failure := contract.ProxyFailure{Time: f.Time, Reason: f.Reason}
			if f.Host != "" {
				failure.Host = &f.Host
			}
			if f.Port != 0 {
				port := int(f.Port)
				failure.Port = &port
			}
			proxy.RecentFailures = append(proxy.RecentFailures, failure)
		}
		out.Proxy = proxy
	}
	if pool := h.AddressPool; pool != nil {
		prefix := pool.Prefix
		used := int64(pool.Used)
		capacity := int64(pool.Capacity)
		utilPct := int64(pool.UtilizationPct)
		activeFlows := int64(pool.ActiveFlows)
		evictions := count(pool.Evictions)
		exhausted := count(pool.ExhaustedCount)
		out.AddressPool = &contract.AddressPool{
			Prefix:         &prefix,
			Used:           &used,
			Capacity:       &capacity,
			UtilizationPct: &utilPct,
			ActiveFlows:    &activeFlows,
			Evictions:      &evictions,
			ExhaustedCount: &exhausted,
			LastEviction:   pool.LastEviction,
			LastExhausted:  pool.LastExhausted,
		}
	}
	if d := h.DNS; d != nil {
		assignFailed := count(d.AssignFailed)
		upstreamFailed := count(d.UpstreamFailed)
		blocked := count(d.BlockedNeedsCode)
		dnsStats := &contract.DNSStats{
			AssignFailed:     &assignFailed,
			UpstreamFailed:   &upstreamFailed,
			BlockedNeedsCode: &blocked,
		}
		if len(d.Recent) > 0 {
			recent := make([]contract.DNSFailure, 0, len(d.Recent))
			for _, f := range d.Recent {
				t := f.Time
				stage := f.Stage
				reason := f.Reason
				item := contract.DNSFailure{Time: &t, Stage: &stage, Reason: &reason}
				if f.Host != "" {
					host := f.Host
					item.Host = &host
				}
				if f.Client != "" {
					client := f.Client
					item.Client = &client
				}
				recent = append(recent, item)
			}
			dnsStats.RecentFailures = &recent
		}
		out.DNS = dnsStats
	}
	return out
}

// count fits a proxy counter into the contract's signed integer.
func count(n uint64) int64 {
	if n > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(n)
}

// BuildContract describes a Forge build for the contract.
func BuildContract(b version.Build) contract.BuildInfo {
	out := contract.BuildInfo{Commit: b.Commit, Modified: b.Modified}
	if b.Version != "" {
		out.Version = &b.Version
	}
	if !b.Date.IsZero() {
		out.CommitTime = &b.Date
	}
	return out
}

// BuildFromContract is the reverse, for comparing a running daemon's build.
func BuildFromContract(b contract.BuildInfo) version.Build {
	out := version.Build{Commit: b.Commit, Modified: b.Modified}
	if b.Version != nil {
		out.Version = *b.Version
	}
	if b.CommitTime != nil {
		out.Date = *b.CommitTime
	}
	return out
}

// RulesContract describes the gateway's rules for apps.
func RulesContract(r Rules) contract.HostnameRules {
	out := contract.HostnameRules{
		ContractVersion: contract.ContractVersionV9, ProxyDomains: nonNil(r.ProxyDomains), DirectDomains: nonNil(r.DirectDomains),
		DNSDomains: nonNil(r.DNSDomains), Routes: nonNil(r.Routes), SyntheticPrefix: r.SyntheticPrefix, DirectDNSServer: r.DirectDNSServer,
	}
	if r.DNSAddress != "" {
		out.DNSAddress = &r.DNSAddress
	}
	return out
}

// HostnamePath is how this computer reaches a hostname, as forge vpn client check reads
// it: what its DNS returns, the interface the route to the first address uses, the
// resolver guard for the name, an HTTPS request, and a verdict, one of the closed set,
// optionally followed by ": " and what it means here.
type HostnamePath struct {
	Host      string
	Gateway   string
	Addresses []string
	Guard     string
	Route     string
	HTTPS     string
	Verdict   string
}

// HostnameCheckContract describes a path for apps. Its verdict is split into the contract's
// closed set and the reason after it; a verdict outside the set reads as partial, never as
// safe, with the whole text as its reason.
func HostnameCheckContract(p HostnamePath) contract.HostnameCheck {
	kind, reason, _ := strings.Cut(p.Verdict, ": ")
	verdict := contract.HostnameCheckVerdict(kind)
	if !verdict.Valid() {
		verdict, reason = contract.HostnameCheckVerdictPartial, p.Verdict
	}
	out := contract.HostnameCheck{
		ContractVersion: contract.ContractVersionV9, Host: p.Host, Verdict: verdict, Addresses: nonNil(p.Addresses),
		ResolverGuard: p.Guard, RouteInterface: p.Route, HTTPS: p.HTTPS,
	}
	if p.Gateway != "" {
		out.Gateway = &p.Gateway
	}
	if reason != "" {
		out.Reason = &reason
	}
	return out
}

// RuleAddedStep is what a person must do after adding a hostname rule for name, whose
// queries go to the gateway's DNS address dns.
func RuleAddedStep(name, dns string) string {
	return fmt.Sprintf("Check that Tailscale DNS sends %s to %s as a restricted nameserver, then run sw vpn client guard.", name, dns)
}

// RulesFromRows is the gateway's rules as the rules View's rows hold them, the inverse of
// RuleRows. A kind this Forge does not know is left out.
func RulesFromRows(rows []contract.HostnameRuleRow) Rules {
	r := Rules{ProxyDomains: []string{}, DirectDomains: []string{}, DNSDomains: []string{}, Routes: []string{}}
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
			r.SyntheticPrefix, r.DirectDNSServer, r.DNSAddress = deref(row.SyntheticPrefix), deref(row.DirectDNSServer), deref(row.DNSAddress)
		}
	}
	for _, list := range [][]string{r.ProxyDomains, r.DirectDomains, r.DNSDomains, r.Routes} {
		slices.Sort(list)
	}
	return r
}

// RulesFromRowDocuments is RulesFromRows over the rows as JSON documents; a row that is not
// a HostnameRuleRow is left out.
func RulesFromRowDocuments(documents []json.RawMessage) Rules {
	var rows []contract.HostnameRuleRow
	for _, document := range documents {
		var row contract.HostnameRuleRow
		if json.Unmarshal(document, &row) == nil {
			rows = append(rows, row)
		}
	}
	return RulesFromRows(rows)
}

// RulesFromContract is the gateway's rules as the contract HostnameRules describes them.
func RulesFromContract(r contract.HostnameRules) Rules {
	return Rules{
		ProxyDomains: r.ProxyDomains, DirectDomains: r.DirectDomains, DirectDNSServer: r.DirectDNSServer, DNSDomains: r.DNSDomains,
		Routes: r.Routes, SyntheticPrefix: r.SyntheticPrefix, DNSAddress: deref(r.DNSAddress),
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
